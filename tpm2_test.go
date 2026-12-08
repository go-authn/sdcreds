package sdcreds_test

import (
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/go-authn/sdcreds"
)

var (
	idTPM2       = sdcreds.KeyID{0x0c, 0x7c, 0xc0, 0x7b, 0x11, 0x76, 0x45, 0x91, 0x9c, 0x4b, 0x0b, 0xea, 0x08, 0xbc, 0x20, 0xfe}
	idTPM2Pinned = sdcreds.KeyID{0xd4, 0x06, 0x2d, 0xfb, 0x71, 0xad, 0x4c, 0x86, 0x80, 0x4b, 0x40, 0xef, 0x11, 0x80, 0xf1, 0xfc}
	idTPM2PubKey = sdcreds.KeyID{0xfa, 0xf7, 0xeb, 0x93, 0x41, 0xe3, 0x41, 0x2c, 0xa1, 0xa4, 0x36, 0xf9, 0x5a, 0x29, 0x36, 0x2f}
)

func pad8(b []byte) []byte {
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	return b
}

// tpm2Cred builds the bytes of a TPM2 credential as systemd lays them out:
// header, IV, TPM2 header (+ blob, policy hash), optional pinned SRK, metadata
// and tag. The ciphertext is not real: Parse needs no key.
func tpm2Cred(id sdcreds.KeyID, mask uint64, bank, prim uint16, blob, policy, srk []byte) []byte {
	b := append([]byte(nil), id[:]...)
	b = binary.LittleEndian.AppendUint32(b, 32)
	b = binary.LittleEndian.AppendUint32(b, 1)
	b = binary.LittleEndian.AppendUint32(b, 12)
	b = binary.LittleEndian.AppendUint32(b, 16)
	b = pad8(append(b, make([]byte, 12)...))
	b = binary.LittleEndian.AppendUint64(b, mask)
	b = binary.LittleEndian.AppendUint16(b, bank)
	b = binary.LittleEndian.AppendUint16(b, prim)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(blob)))
	b = binary.LittleEndian.AppendUint32(b, uint32(len(policy)))
	b = pad8(append(append(b, blob...), policy...))
	if srk != nil {
		b = binary.LittleEndian.AppendUint32(b, uint32(len(srk)))
		b = pad8(append(b, srk...))
	}
	b = append(b, make([]byte, 24+16)...) // metadata (empty name) + tag
	return b
}

func TestParseTPM2Fields(t *testing.T) {
	blob := []byte("blob-bytes")
	policy := make([]byte, 32)
	policy[0] = 0xAA
	h, err := sdcreds.Parse(tpm2Cred(idTPM2, 1<<7|1<<0, 0x000B, 0x0001, blob, policy, nil))
	if err != nil {
		t.Fatal(err)
	}
	p := h.TPM2
	if p == nil || p.PCRMask != 0x81 || p.PCRBank != 0x000B || p.PrimaryAlg != 1 ||
		string(p.Blob) != "blob-bytes" || len(p.PolicyHash) != 32 || p.PolicyHash[0] != 0xAA || p.PinnedSRK != nil {
		t.Fatalf("fields: %+v", p)
	}
	if !h.ID.UsesTPM2() || h.ID.PinnedSRK() || h.ID.UsesPublicKey() || h.ID.UsesHostKey() {
		t.Fatal("id predicates")
	}
	h, err = sdcreds.Parse(tpm2Cred(idTPM2Pinned, 0, 0x000C, 0x0023, blob, policy, []byte("srk-bytes")))
	if err != nil {
		t.Fatal(err)
	}
	if string(h.TPM2.PinnedSRK) != "srk-bytes" || h.TPM2.PCRMask != 0 || h.TPM2.PrimaryAlg != 0x23 || !h.ID.PinnedSRK() {
		t.Fatalf("pinned: %+v", h.TPM2)
	}
}

func TestParseTPM2Refusals(t *testing.T) {
	policy := make([]byte, 32)
	good := func() []byte { return tpm2Cred(idTPM2, 1, 0x000B, 1, []byte("blob"), policy, nil) }
	const base = 32 + 16 // id+sizes, then IV padded to 16 bytes: the TPM2 header starts at 48
	mut := func(off int, v uint64, size int) []byte {
		b := good()
		switch size {
		case 2:
			binary.LittleEndian.PutUint16(b[off:], uint16(v))
		case 4:
			binary.LittleEndian.PutUint32(b[off:], uint32(v))
		case 8:
			binary.LittleEndian.PutUint64(b[off:], v)
		}
		return b
	}
	pinned := func(size uint32) []byte {
		b := tpm2Cred(idTPM2Pinned, 1, 0x000B, 1, []byte("blob"), policy, []byte("srk"))
		// the pinned size field follows the padded TPM2 header + blob + policy
		off := (base + 20 + 4 + 32 + 7) &^ 7
		binary.LittleEndian.PutUint32(b[off:], size)
		return b
	}
	cases := []struct {
		name string
		b    []byte
	}{
		{"mask above PCR 23", mut(base, 1<<24, 8)},
		{"mask all ones", mut(base, ^uint64(0), 8)},
		{"bank unknown", mut(base+8, 0x0010, 2)},
		{"bank zero", mut(base+8, 0, 2)},
		{"primary unknown", mut(base+10, 0x0008, 2)},
		{"blob size over the field maximum", mut(base+12, sdcreds.FieldMax+1, 4)},
		{"blob size 2^32-1 (32-bit wrap)", mut(base+12, 0xFFFFFFFF, 4)},
		{"policy size over the field maximum", mut(base+16, sdcreds.FieldMax+1, 4)},
		{"policy size 2^32-1 (32-bit wrap)", mut(base+16, 0xFFFFFFFF, 4)},
		{"blob larger than what remains", mut(base+12, 4096, 4)},
		{"pinned size over the field maximum", pinned(sdcreds.FieldMax + 1)},
		{"pinned size 2^32-1 (32-bit wrap)", pinned(0xFFFFFFFF)},
		{"pinned size larger than what remains", pinned(4096)},
	}
	for _, c := range cases {
		err := noPanic(t, c.name, func() error { _, err := sdcreds.Parse(c.b); return err })
		if !errors.Is(err, sdcreds.ErrFormat) {
			t.Errorf("%s: got %v, want ErrFormat", c.name, err)
		}
	}
}

// Every truncation of a good credential is refused, never a panic.
func TestParseTPM2Truncations(t *testing.T) {
	policy := make([]byte, 32)
	for _, b := range [][]byte{
		tpm2Cred(idTPM2, 1, 0x000B, 1, []byte("blob"), policy, nil),
		tpm2Cred(idTPM2Pinned, 1, 0x000B, 1, []byte("blob"), policy, []byte("srk")),
	} {
		for n := 0; n < len(b); n++ {
			err := noPanic(t, "truncation", func() error { _, err := sdcreds.Parse(b[:n]); return err })
			if err == nil {
				t.Fatalf("a credential truncated to %d of %d bytes parsed", n, len(b))
			}
		}
	}
}

func TestParsePublicKeyModesAreLaterPhase(t *testing.T) {
	_, err := sdcreds.Parse(tpm2Cred(idTPM2PubKey, 1, 0x000B, 1, []byte("b"), make([]byte, 32), nil))
	var ue *sdcreds.UnsupportedModeError
	if !errors.As(err, &ue) || !ue.Known || !strings.Contains(err.Error(), "later phase") {
		t.Fatalf("got %v", err)
	}
	if !ue.ID.UsesPublicKey() {
		t.Fatal("UsesPublicKey")
	}
}

// noPanic runs f and reports a panic as an assertion failure, so a guard that
// is removed fails by what it should have returned, not by a crash.
func noPanic(t *testing.T, what string, f func() error) error {
	t.Helper()
	var err error
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%s: panicked instead of refusing: %v", what, r)
		}
	}()
	err = f()
	return err
}

// The field bound is asserted with the bytes really present: a size over
// FieldMax is refused even when the buffer holds it, one at the bound parses.
func TestParseTPM2FieldBoundBothSides(t *testing.T) {
	big := func(n int) []byte { return make([]byte, n) }
	pol := make([]byte, 32)
	cases := []struct {
		name string
		b    []byte
		ok   bool
	}{
		{"blob at the bound", tpm2Cred(idTPM2, 1, 0x000B, 1, big(sdcreds.FieldMax), pol, nil), true},
		{"blob over the bound", tpm2Cred(idTPM2, 1, 0x000B, 1, big(sdcreds.FieldMax+1), pol, nil), false},
		{"policy at the bound", tpm2Cred(idTPM2, 1, 0x000B, 1, []byte("b"), big(sdcreds.FieldMax), nil), true},
		{"policy over the bound", tpm2Cred(idTPM2, 1, 0x000B, 1, []byte("b"), big(sdcreds.FieldMax+1), nil), false},
		{"srk at the bound", tpm2Cred(idTPM2Pinned, 1, 0x000B, 1, []byte("b"), pol, big(sdcreds.FieldMax)), true},
		{"srk over the bound", tpm2Cred(idTPM2Pinned, 1, 0x000B, 1, []byte("b"), pol, big(sdcreds.FieldMax+1)), false},
	}
	for _, c := range cases {
		err := noPanic(t, c.name, func() error { _, err := sdcreds.Parse(c.b); return err })
		if c.ok && err != nil {
			t.Errorf("%s: refused: %v", c.name, err)
		}
		if !c.ok && !errors.Is(err, sdcreds.ErrFormat) {
			t.Errorf("%s: got %v, want ErrFormat", c.name, err)
		}
	}
}

// Sizes that fit FieldMax but not the buffer are refused by assertion, for
// every cut of a good credential, without a panic.
func TestParseTPM2TruncationsDoNotPanic(t *testing.T) {
	policy := make([]byte, 32)
	for _, b := range [][]byte{
		tpm2Cred(idTPM2, 1, 0x000B, 1, []byte("blob"), policy, nil),
		tpm2Cred(idTPM2Pinned, 1, 0x000B, 1, []byte("blob"), policy, []byte("srk")),
	} {
		for n := 0; n < len(b); n++ {
			err := noPanic(t, "truncation", func() error { _, err := sdcreds.Parse(b[:n]); return err })
			if err == nil {
				t.Fatalf("a credential cut to %d of %d bytes parsed", n, len(b))
			}
		}
	}
}

func TestDecryptTPM2WithoutUnsealerDoesNotPanic(t *testing.T) {
	cred := tpm2Cred(idTPM2, 0x81, 0x000B, 1, []byte("blob"), make([]byte, 32), nil)
	err := noPanic(t, "nil unsealer", func() error {
		_, _, err := sdcreds.Decrypt(cred, sdcreds.DecryptOptions{})
		return err
	})
	if !errors.Is(err, sdcreds.ErrTPM2Unavailable) {
		t.Fatalf("got %v", err)
	}
}

type fakeUnsealer struct {
	secret []byte
	err    error
	got    *sdcreds.TPM2Params
}

func (f *fakeUnsealer) Unseal(p *sdcreds.TPM2Params) ([]byte, error) {
	f.got = p
	return f.secret, f.err
}

func TestDecryptTPM2Unsealer(t *testing.T) {
	cred := tpm2Cred(idTPM2, 0x81, 0x000B, 1, []byte("blob"), make([]byte, 32), nil)
	if _, _, err := sdcreds.Decrypt(cred, sdcreds.DecryptOptions{}); !errors.Is(err, sdcreds.ErrTPM2Unavailable) {
		t.Fatalf("no unsealer: %v", err)
	}
	boom := errors.New("tpm said no")
	f := &fakeUnsealer{err: boom}
	if _, _, err := sdcreds.Decrypt(cred, sdcreds.DecryptOptions{TPM2: f}); !errors.Is(err, boom) {
		t.Fatalf("unsealer error: %v", err)
	}
	if f.got == nil || f.got.PCRMask != 0x81 || string(f.got.Blob) != "blob" {
		t.Fatalf("the unsealer got %+v", f.got)
	}
	f = &fakeUnsealer{secret: nil}
	if _, _, err := sdcreds.Decrypt(cred, sdcreds.DecryptOptions{TPM2: f}); !errors.Is(err, sdcreds.ErrInvalid) {
		t.Fatalf("empty secret: %v", err)
	}
	// With a secret the AEAD still refuses a credential whose ciphertext is not real.
	f = &fakeUnsealer{secret: []byte("k")}
	if _, _, err := sdcreds.Decrypt(cred, sdcreds.DecryptOptions{TPM2: f}); err == nil {
		t.Fatal("a forged credential decrypted")
	}
}

func TestEncryptTPM2IsRefused(t *testing.T) {
	_, err := sdcreds.Encrypt([]byte("x"), sdcreds.EncryptOptions{Key: idTPM2})
	var ue *sdcreds.UnsupportedModeError
	if !errors.As(err, &ue) {
		t.Fatalf("got %v", err)
	}
}
