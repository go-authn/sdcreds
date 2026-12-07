// Package sdcreds reads and writes the systemd credential format produced by
// "systemd-creds encrypt" (v262.2, src/shared/creds-util.c), byte for byte.
//
// Decrypt covers null, host and host-scoped credentials, and (phase 2) the
// credentials sealed with "--with-key=tpm2" and "host+tpm2", scoped and
// pinned-SRK variants included, through a TPM2Unsealer (see the tpm2unseal
// subpackage). Encrypt covers the TPM-free modes only. The "+public-key"
// types (PolicyAuthorize over a PCR signature) are recognised and refused
// with an *UnsupportedModeError; a later phase will handle them. A PIN
// (PolicyAuthValue) and pcrlock (PolicyAuthorizeNV) cannot appear in a
// credential file: systemd passes neither when it seals one.
package sdcreds

import "fmt"

// KeyID is the 16-byte key-type identifier stored at offset 0 of every
// encrypted credential (cu.h:86-109).
type KeyID [16]byte

// The key types phase 1 can encrypt and decrypt.
var (
	// IDHost is CRED_AES256_GCM_BY_HOST (cu.h:86).
	IDHost = KeyID{0x5a, 0x1c, 0x6a, 0x86, 0xdf, 0x9d, 0x40, 0x96, 0xb1, 0xd5, 0xa6, 0x5e, 0x08, 0x62, 0xf1, 0x9a}
	// IDHostScoped is CRED_AES256_GCM_BY_HOST_SCOPED (cu.h:87).
	IDHostScoped = KeyID{0x55, 0xb9, 0xed, 0x1d, 0x38, 0x59, 0x4d, 0x43, 0xa8, 0x31, 0x9d, 0x2e, 0xbb, 0x33, 0x2a, 0xc6}
	// IDNull is CRED_AES256_GCM_BY_NULL (cu.h:109).
	IDNull = KeyID{0x05, 0x84, 0x69, 0xda, 0xf6, 0xf5, 0x43, 0x24, 0x80, 0x05, 0x49, 0xda, 0x0f, 0x8e, 0xa2, 0xfb}
)

// tpmMode describes one of the key types that involve a TPM2 (cu.h:86-109).
type tpmMode struct {
	name   string
	host   bool // the host secret is mixed in (CRED_KEY_REQUIRES_HOST)
	scoped bool // bound to a user (CRED_KEY_IS_SCOPED)
	pinned bool // a pinned SRK follows the TPM2 header (CRED_KEY_REQUIRES_TPM2_PINNED_SRK)
	pubkey bool // sealed against a PCR signature key: PolicyAuthorize, a later phase
}

// tpmIDs are the stored key types that need a TPM2. The ones with pubkey set
// need a PCR signature too (a later phase) and are refused.
var tpmIDs = map[KeyID]tpmMode{
	{0x0c, 0x7c, 0xc0, 0x7b, 0x11, 0x76, 0x45, 0x91, 0x9c, 0x4b, 0x0b, 0xea, 0x08, 0xbc, 0x20, 0xfe}: {name: "tpm2"},
	{0xfa, 0xf7, 0xeb, 0x93, 0x41, 0xe3, 0x41, 0x2c, 0xa1, 0xa4, 0x36, 0xf9, 0x5a, 0x29, 0x36, 0x2f}: {name: "tpm2+public-key", pubkey: true},
	{0x93, 0xa8, 0x94, 0x09, 0x48, 0x74, 0x44, 0x90, 0x90, 0xca, 0xf2, 0xfc, 0x93, 0xca, 0xb5, 0x53}: {name: "host+tpm2", host: true},
	{0xef, 0x4a, 0xc1, 0x36, 0x79, 0xa9, 0x48, 0x0e, 0xa7, 0xdb, 0x68, 0x89, 0x7f, 0x9f, 0x16, 0x5d}: {name: "host+tpm2 scoped", host: true, scoped: true},
	{0xaf, 0x49, 0x50, 0xa8, 0x49, 0x13, 0x4e, 0xb1, 0xa7, 0x38, 0x46, 0x30, 0x4f, 0xf3, 0x0c, 0x05}: {name: "host+tpm2+public-key", host: true, pubkey: true},
	{0xad, 0xbc, 0x4c, 0xa3, 0xef, 0xb6, 0x42, 0x01, 0xba, 0x88, 0x1b, 0x6f, 0x2e, 0x40, 0x95, 0xea}: {name: "host+tpm2+public-key scoped", host: true, scoped: true, pubkey: true},
	{0xd4, 0x06, 0x2d, 0xfb, 0x71, 0xad, 0x4c, 0x86, 0x80, 0x4b, 0x40, 0xef, 0x11, 0x80, 0xf1, 0xfc}: {name: "tpm2 pinned-srk", pinned: true},
	{0x5e, 0x2d, 0x5c, 0x76, 0x03, 0x72, 0x4e, 0xaf, 0x84, 0x3c, 0x6f, 0xb5, 0xf6, 0x40, 0x98, 0xf5}: {name: "tpm2+public-key pinned-srk", pinned: true, pubkey: true},
	{0x14, 0x14, 0x25, 0x88, 0x18, 0xa2, 0x40, 0xcd, 0x90, 0x0b, 0xce, 0x86, 0x2d, 0xb5, 0xc7, 0xb9}: {name: "host+tpm2 pinned-srk", host: true, pinned: true},
	{0x2a, 0x1f, 0x87, 0x7a, 0x42, 0x75, 0x43, 0x1a, 0xb3, 0xf9, 0xed, 0x1f, 0x5d, 0x8f, 0x66, 0x01}: {name: "host+tpm2 scoped pinned-srk", host: true, scoped: true, pinned: true},
	{0xaf, 0xbf, 0xea, 0xac, 0xeb, 0x6a, 0x4a, 0x37, 0x95, 0x41, 0x9d, 0x13, 0x5c, 0x47, 0xf3, 0x7b}: {name: "host+tpm2+public-key pinned-srk", host: true, pinned: true, pubkey: true},
	{0x16, 0xe4, 0x92, 0x94, 0x9f, 0x94, 0x40, 0x02, 0x86, 0x75, 0x8f, 0x94, 0xb7, 0xc5, 0x2b, 0xc7}: {name: "host+tpm2+public-key scoped pinned-srk", host: true, scoped: true, pinned: true, pubkey: true},
}

// String returns the id as 32 lower-case hex digits.
func (k KeyID) String() string { return fmt.Sprintf("%x", k[:]) }

// Scoped reports whether the key type binds the credential to a user
// (CRED_KEY_IS_SCOPED, cu.h:150).
func (k KeyID) Scoped() bool { return k == IDHostScoped || tpmIDs[k].scoped }

// UsesHostKey reports whether the key type mixes in the host secret
// (CRED_KEY_REQUIRES_HOST).
func (k KeyID) UsesHostKey() bool { return k == IDHost || k == IDHostScoped || tpmIDs[k].host }

// UsesTPM2 reports whether the key is released by a TPM2.
func (k KeyID) UsesTPM2() bool { _, ok := tpmIDs[k]; return ok }

// PinnedSRK reports whether a serialized SRK follows the TPM2 header.
func (k KeyID) PinnedSRK() bool { return tpmIDs[k].pinned }

// UsesPublicKey reports whether the TPM2 policy is a PolicyAuthorize over a PCR
// signature key (the "+public-key" types), which this version refuses.
func (k KeyID) UsesPublicKey() bool { return tpmIDs[k].pubkey }

// Limits, all from cu.h and cu.c at v262.2.
const (
	// NameMax is CREDENTIAL_NAME_MAX = FDNAME_MAX (cu.h:9, fd-util.h:11).
	NameMax = 255
	// PlaintextMax is CREDENTIAL_SIZE_MAX, 1 MiB (cu.h:12).
	PlaintextMax = 1 << 20
	// EncryptedMax is CREDENTIAL_ENCRYPTED_SIZE_MAX, plaintext + 128 KiB (cu.h:21).
	EncryptedMax = PlaintextMax + 128<<10
	// FieldMax is CREDENTIAL_FIELD_SIZE_MAX, the bound for IV, block and tag
	// sizes (cu.c:778).
	FieldMax = 16 << 10
	// HostSecretMax is the biggest host secret file accepted: the machine id
	// (16 bytes) and the 4096 bytes of key material systemd generates. systemd
	// itself reads up to 16 MiB (cu.c:617) but aborts on a secret over 4096
	// bytes, so a bigger file is a key that systemd could not use either.
	HostSecretMax = 16 + 4096

	keySize   = 32 // AES-256 (cu.c:1104)
	blockSize = 1  // EVP_CIPHER_get_block_size(aes-256-gcm), see DESIGN open question 1
	ivSize    = 12 // EVP_CIPHER_get_iv_length(aes-256-gcm)
	tagSize   = 16 // EVP_CIPHER_CTX_get_tag_length

	// scopeFlags is SCOPE_HASH_DATA_BASE_FLAGS: HAS_UID|HAS_MACHINE|HAS_USERNAME (cu.c:766-773).
	scopeFlags = 7

	// Infinity is USEC_INFINITY, the "no timestamp" value.
	Infinity = ^uint64(0)
)
