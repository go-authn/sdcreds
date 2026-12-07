package sdcreds

import "encoding/binary"

// NameValid reports whether s is a valid credential name: a valid file name
// (path-util.c:1162: not empty, not "." or "..", no '/') that is also a valid
// fd name (fd-util.c:553: printable ASCII, no ':'), at most NameMax bytes
// (creds-util.c:49).
func NameValid(s string) bool {
	if s == "" || s == "." || s == ".." || len(s) > NameMax {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < ' ' || c >= 127 || c == ':' || c == '/' {
			return false
		}
	}
	return true
}

// ivMax is the longest IV that Parse accepts (systemd writes 12 bytes).
const ivMax = 128

func align8(n uint64) uint64 { return (n + 7) &^ 7 }

// Header is the unencrypted, authenticated header of a credential
// (cu.c:711-747): the encrypted_credential_header and, for scoped types, the
// scoped_credential_header.
type Header struct {
	ID         KeyID
	KeySize    uint32
	BlockSize  uint32
	IVSize     uint32
	TagSize    uint32
	IV         []byte      // aliases the parsed blob
	ScopeFlags uint64      // zero unless the key type is scoped
	TPM2       *TPM2Params // nil unless the key type needs a TPM2

	aadLen uint64 // bytes [0, aadLen) are the GCM additional data
}

// AADLen is the length of the additional authenticated data: every header
// byte, padding included (cu.c:1204-1206).
func (h *Header) AADLen() int { return int(h.aadLen) }

// classify reads the id and refuses what phase 1 cannot handle, in systemd's
// order (cu.c:1379-1383).
func classify(blob []byte) (KeyID, error) {
	var id KeyID
	if len(blob) < len(id) {
		return id, ErrFormat
	}
	copy(id[:], blob)
	switch id {
	case IDHost, IDHostScoped, IDNull:
		return id, nil
	}
	if m, ok := tpmIDs[id]; ok {
		if m.pubkey {
			return id, &UnsupportedModeError{ID: id, Known: true, Mode: m.name,
				Reason: "credential mode \"" + m.name + "\" needs a PCR signature (PolicyAuthorize), which is for a later phase"}
		}
		return id, nil
	}
	return id, &UnsupportedModeError{ID: id}
}

// Parse validates the structure of blob without any key and returns its
// header. It never allocates in proportion to a size read from the input, and
// every size is bounded before it is used. blob must not exceed EncryptedMax.
// The checks follow cu.c:1412-1438 and cu.c:1550-1564 and 1591-1608.
func Parse(blob []byte) (*Header, error) {
	if uint64(len(blob)) > EncryptedMax {
		return nil, ErrTooLarge
	}
	id, err := classify(blob)
	if err != nil {
		return nil, err
	}
	n := uint64(len(blob))
	const fixed = 16 + 4*4 // id + key, block, iv, tag sizes (offsetof(iv))
	if n < fixed {
		return nil, ErrFormat
	}
	h := &Header{
		ID:        id,
		KeySize:   binary.LittleEndian.Uint32(blob[16:]),
		BlockSize: binary.LittleEndian.Uint32(blob[20:]),
		IVSize:    binary.LittleEndian.Uint32(blob[24:]),
		TagSize:   binary.LittleEndian.Uint32(blob[28:]),
	}
	if h.KeySize != keySize {
		return nil, ErrFormat
	}
	// The cipher expectations of cu.c:1591-1608: this version speaks AES-256-GCM
	// only, which fixes the block and tag sizes (and so bounds them by FieldMax);
	// the IV size is bounded by FieldMax (cu.c:1573) and may not be zero. Past
	// ivMax it is refused: a GCM nonce that long is only ever hashed down, and
	// no writer produces one.
	if h.BlockSize != blockSize || h.TagSize != tagSize || h.IVSize == 0 || h.IVSize > FieldMax || h.IVSize > ivMax {
		return nil, ErrFormat
	}
	var scoped uint64
	if id.Scoped() {
		scoped = 8
	}
	const metaMin = 8 + 8 + 4 // offsetof(metadata_credential_header, name)
	p := align8(fixed + uint64(h.IVSize))
	var tpm uint64
	if id.UsesTPM2() {
		tpm = align8(tpm2HeaderSize)
	}
	if id.PinnedSRK() {
		tpm += align8(4)
	}
	if n < p+tpm+scoped+align8(metaMin)+uint64(h.TagSize) {
		return nil, ErrFormat
	}
	h.IV = blob[fixed : fixed+uint64(h.IVSize)]
	if id.UsesTPM2() {
		t, np, err := parseTPM2(blob, p, id, uint64(h.TagSize))
		if err != nil {
			return nil, err
		}
		h.TPM2, p = t, np
	}
	if id.Scoped() {
		h.ScopeFlags = binary.LittleEndian.Uint64(blob[p:])
		if h.ScopeFlags != scopeFlags {
			return nil, &UnsupportedModeError{ID: id, Known: true, Reason: "scoped credential with unsupported flags"}
		}
		p += 8
	}
	h.aadLen = p
	return h, nil
}

// TPM2 algorithm identifiers a credential may carry (TCG Algorithm Registry;
// tpm2_hash_algorithms and the asymmetric list of tpm2-util.c).
const (
	algRSA    = 0x0001
	algSHA1   = 0x0004
	algSHA256 = 0x000B
	algSHA384 = 0x000C
	algSHA512 = 0x000D
	algECC    = 0x0023
)

// pcrMaskMax is TPM2_PCRS_MASK: PCRs 0 to 23.
const pcrMaskMax = 1<<24 - 1

// tpm2HeaderSize is offsetof(tpm2_credential_header, policy_hash_and_blob).
const tpm2HeaderSize = 8 + 2 + 2 + 4 + 4

// TPM2Params are the fields of the tpm2_credential_header (cu.c:721-730) and,
// for pinned-SRK types, of the tpm2_pinned_srk_credential_header (cu.c:739).
// The byte slices alias the parsed blob.
type TPM2Params struct {
	// PCRMask selects PCRs 0 to 23 (bit n is PCR n); zero means no PCR policy.
	PCRMask uint64
	// PCRBank is the hash algorithm of the PCR bank: SHA-1 (0x4), SHA-256
	// (0xB), SHA-384 (0xC) or SHA-512 (0xD).
	PCRBank uint16
	// PrimaryAlg is the primary key algorithm: RSA (0x1) or ECC (0x23).
	PrimaryAlg uint16
	// Blob is the sealed object, TPM2B_PRIVATE then TPM2B_PUBLIC.
	Blob []byte
	// PolicyHash is the policy digest the object was sealed with.
	PolicyHash []byte
	// PinnedSRK is the serialized SRK the credential is pinned to: the
	// persistent handle, its name and its public area. Nil unless the key type
	// is a pinned-SRK one.
	PinnedSRK []byte
}

// parseTPM2 reads the TPM2 header at blob[p:] in the order, and with the
// checks, of cu.c:1442-1512. It returns the parameters and the offset after
// them. Every size is a uint32 widened to uint64 before it is added, so the
// arithmetic cannot wrap on a 32-bit platform.
func parseTPM2(blob []byte, p uint64, id KeyID, tagSz uint64) (*TPM2Params, uint64, error) {
	n := uint64(len(blob))
	scopedHdr := uint64(0)
	if id.Scoped() {
		scopedHdr = 8
	}
	const metaMin = 8 + 8 + 4
	// After the TPM2 header: the pinned SRK header, the scoped header, the
	// metadata header and the tag must still fit (cu.c:1461-1469).
	tail := scopedHdr + align8(metaMin) + tagSz
	pinnedMin := uint64(0)
	if id.PinnedSRK() {
		pinnedMin = align8(4)
	}
	// Parse has checked that tpm2HeaderSize (padded) fits before the tail.
	t := &TPM2Params{
		PCRMask:    binary.LittleEndian.Uint64(blob[p:]),
		PCRBank:    binary.LittleEndian.Uint16(blob[p+8:]),
		PrimaryAlg: binary.LittleEndian.Uint16(blob[p+10:]),
	}
	blobSize := uint64(binary.LittleEndian.Uint32(blob[p+12:]))
	hashSize := uint64(binary.LittleEndian.Uint32(blob[p+16:]))
	if t.PCRMask > pcrMaskMax {
		return nil, 0, ErrFormat
	}
	switch t.PCRBank {
	case algSHA1, algSHA256, algSHA384, algSHA512:
	default:
		return nil, 0, ErrFormat
	}
	switch t.PrimaryAlg {
	case algRSA, algECC:
	default:
		return nil, 0, ErrFormat
	}
	if blobSize > FieldMax || hashSize > FieldMax {
		return nil, 0, ErrFormat
	}
	if n < p+align8(tpm2HeaderSize+blobSize+hashSize)+pinnedMin+tail {
		return nil, 0, ErrFormat
	}
	d := p + tpm2HeaderSize
	t.Blob = blob[d : d+blobSize : d+blobSize]
	t.PolicyHash = blob[d+blobSize : d+blobSize+hashSize : d+blobSize+hashSize]
	p += align8(tpm2HeaderSize + blobSize + hashSize)
	if id.PinnedSRK() {
		srkSize := uint64(binary.LittleEndian.Uint32(blob[p:]))
		if srkSize > FieldMax {
			return nil, 0, ErrFormat
		}
		if n < p+align8(4+srkSize)+tail {
			return nil, 0, ErrFormat
		}
		t.PinnedSRK = blob[p+4 : p+4+srkSize : p+4+srkSize]
		p += align8(4 + srkSize)
	}
	return t, p, nil
}
