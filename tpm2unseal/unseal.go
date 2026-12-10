// Package tpm2unseal opens the TPM2 key of a systemd credential: it implements
// sdcreds.TPM2Unsealer on a TPM reached through go-tpm2, in pure Go and without
// systemd or the systemd-creds binary.
//
// What it does, as tpm2_unseal does (tpm2-util.c): recreate the primary key
// (the legacy storage template, or the persistent SRK a pinned credential
// names), load the sealed object under it, run a policy session through
// PolicyPCR over the recorded PCR mask and bank, compare the policy digest the
// session reached with the one recorded in the credential, and only then
// unseal, over a salted, parameter-encrypted session.
//
// A PCR state that changed since sealing is reported as sdcreds.ErrPCRChanged
// before the TPM is asked for the secret.
package tpm2unseal

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/go-authn/sdcreds"
	"github.com/go-tpm2/common"
	"github.com/go-tpm2/tpm2"
)

// Unsealer unseals credentials on the TPM at Device. The TPM is opened for
// each Unseal and closed after it, so an Unsealer holds nothing between calls
// and is safe for concurrent use.
type Unsealer struct {
	// Device names the TPM: "" for /dev/tpmrm0, a device path, or a TCTI-style
	// string ("device:/dev/tpmrm0", "swtpm:host=H,port=P"). See Open.
	Device string
}

var _ sdcreds.TPM2Unsealer = (*Unsealer)(nil)

// New returns an Unsealer for the TPM at device (see Open).
func New(device string) *Unsealer { return &Unsealer{Device: device} }

// firstPersistent and lastPersistent bound the persistent handle range, TCG
// "TPM 2.0 Part 2", TPM_HT_PERSISTENT.
const (
	firstPersistent = 0x81000000
	lastPersistent  = 0x81FFFFFF
)

// openTransport opens the TPM; a seam for the tests.
var openTransport = Open

// Unseal implements sdcreds.TPM2Unsealer. It is UnsealContext with a context
// that is never done.
func (u *Unsealer) Unseal(p *sdcreds.TPM2Params) ([]byte, error) {
	return u.UnsealContext(context.Background(), p)
}

// cancelGrace is how long UnsealContext lets the unseal wind down after ctx is
// done (a command in flight finishes, the transient handles are flushed)
// before it returns ctx.Err() and leaves the unseal to end by itself. A seam
// for the tests.
var cancelGrace = 250 * time.Millisecond

// closeBound is how long the unseal goroutine of a returned call is left to
// end by itself (a slow TPM answers, the flushes go out) before the transport
// is closed under it. A seam for the tests.
var closeBound = 60 * time.Second

// Seams for the tests: the unseal itself, and the wipe of a secret nobody takes.
var (
	unsealFunc = unseal
	wipeSecret = func(b []byte) { clear(b) }
)

// tpmCCFlushContext is TPM_CC_FlushContext (TCG TPM 2.0 Part 2, TPM_CC).
const tpmCCFlushContext = 0x00000165

// ctxTransport refuses every command but FlushContext once ctx is done, so a
// cancelled unseal stops asking the TPM yet still releases the handles and
// sessions it holds (closing the transport instead would strand them on a
// device without a resource manager).
type ctxTransport struct {
	Transport
	ctx context.Context
}

func (c ctxTransport) Send(cmd []byte) ([]byte, error) {
	if err := c.ctx.Err(); err != nil &&
		!(len(cmd) >= 10 && binary.BigEndian.Uint32(cmd[6:10]) == tpmCCFlushContext) {
		return nil, err
	}
	return c.Transport.Send(cmd)
}

// UnsealContext is Unseal bounded by ctx. A ctx already done returns its error
// without opening the TPM. When ctx is done during the unseal, no further
// command is sent but the flushes; if the unseal has not ended cancelGrace
// later, ctx.Err() is returned and the unseal is left to end by itself (a slow
// command answers, the flushes go out). A TPM still silent after closeBound
// has its transport closed under it, whether or not the close makes the
// blocked call return: the call, its goroutine and the descriptor are released when
// the device lets the pending I/O go (a swtpm connection does; a character
// device depends on its driver, and /dev/tpmrm0 flushes the handles of a
// closed descriptor itself, where a raw device or swtpm cannot). A secret
// that arrives after that is wiped. An abandoned call holds a descriptor and
// two goroutines until the TPM answers or closeBound passes, so callers should
// bound their concurrency; on a raw /dev/tpm0 (one open at a time) a retry in
// that window fails as ErrTPM2Unavailable.
func (u *Unsealer) UnsealContext(ctx context.Context, p *sdcreds.TPM2Params) ([]byte, error) {
	if p == nil {
		return nil, sdcreds.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	priv, pub, err := splitBlob(p.Blob)
	if err != nil {
		return nil, err
	}
	tr, err := openTransport(u.Device)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", sdcreds.ErrTPM2Unavailable, err)
	}
	type result struct {
		secret []byte
		err    error
	}
	done := make(chan result, 1)
	run, wipe := unsealFunc, wipeSecret // read here: the goroutines below outlive the call
	go func() {
		var s []byte
		var err error
		defer func() {
			if r := recover(); r != nil { // a panic here must not escape the caller's recover
				s, err = nil, fmt.Errorf("tpm2unseal: panic: %v", r)
			}
			_ = tr.Close()
			done <- result{s, err}
		}()
		s, err = run(tpm2.New(ctxTransport{tr, ctx}), p, priv, pub)
	}()
	select {
	case r := <-done:
		return finish(ctx, r.secret, r.err)
	case <-ctx.Done():
	}
	timer := time.NewTimer(cancelGrace)
	defer timer.Stop()
	select {
	case r := <-done:
		return finish(ctx, r.secret, r.err)
	case <-timer.C:
	}
	// The call returns now, but the unseal goroutine is left to finish: a slow
	// command answers, ctxTransport refuses the next one, and the deferred
	// flushes go out. Only a TPM silent for closeBound is closed under it.
	bound := closeBound
	go func() {
		t := time.NewTimer(bound)
		defer t.Stop()
		select {
		case r := <-done:
			wipe(r.secret)
		case <-t.C:
			_ = tr.Close() // may wait on the device; the unseal goroutine closes it again, harmlessly
			wipe((<-done).secret)
		}
	}()
	return nil, ctx.Err()
}

// finish turns the end of an unseal into its result: a ctx done by then wins,
// and the secret is wiped.
func finish(ctx context.Context, secret []byte, err error) ([]byte, error) {
	if cerr := ctx.Err(); cerr != nil {
		wipeSecret(secret)
		return nil, cerr
	}
	return secret, err
}

// splitBlob reads the sealed object: TPM2B_PRIVATE then TPM2B_PUBLIC. A
// trailing encrypted seed (an object to import) is refused: systemd's
// credentials never carry one.
func splitBlob(blob []byte) (priv, pub []byte, err error) {
	priv, rest, err := common.UnmarshalTPM2B(blob)
	if err == nil {
		// One check for both reads: a failed read returns no rest.
		pub, rest, err = common.UnmarshalTPM2B(rest)
	}
	if err != nil {
		return nil, nil, sdcreds.ErrFormat
	}
	if len(rest) != 0 {
		return nil, nil, &sdcreds.UnsupportedModeError{Known: true, Reason: "a sealed object carrying an encrypted seed (import) is not supported"}
	}
	return priv, pub, nil
}

// selection turns a PCR mask into the selection UnsealSalted takes. A zero mask
// is an empty selection: no PCR policy.
func selection(p *sdcreds.TPM2Params) []tpm2.PCRSelection {
	var pcrs []int
	for i := 0; i < 24; i++ {
		if p.PCRMask>>uint(i)&1 == 1 {
			pcrs = append(pcrs, i)
		}
	}
	if len(pcrs) == 0 {
		return nil
	}
	return []tpm2.PCRSelection{{Hash: p.PCRBank, PCRs: pcrs}}
}

func unseal(t *tpm2.TPM, p *sdcreds.TPM2Params, priv, pub []byte) ([]byte, error) {
	var (
		primary       uint32
		primaryPublic []byte
		err           error
	)
	if p.PinnedSRK != nil {
		primary, primaryPublic, err = pinnedPrimary(t, p.PinnedSRK)
		if err != nil {
			return nil, err
		}
	} else {
		var h uint32
		h, primaryPublic, err = t.CreateLegacyStoragePrimary(p.PrimaryAlg)
		if err != nil {
			return nil, classify(err)
		}
		primary = h
		defer func() { _ = t.FlushContext(h) }()
	}
	secret, err := t.UnsealSalted(primary, primaryPublic, priv, pub, selection(p), p.PolicyHash)
	if err != nil {
		return nil, classify(err)
	}
	return secret, nil
}

// pinnedPrimary resolves the persistent SRK a pinned credential names. The
// serialization is systemd's tpm2_calculate_serialize: handle (u32), TPM2B_NAME,
// the ESYS resource type 1 (u32), TPM2B_PUBLIC, all big-endian. The TPM's object
// at that handle must have exactly that Name, so a credential cannot make us
// load under another key.
func pinnedPrimary(t *tpm2.TPM, srk []byte) (handle uint32, public []byte, err error) {
	if len(srk) < 4 {
		return 0, nil, sdcreds.ErrFormat
	}
	handle = binary.BigEndian.Uint32(srk)
	name, rest, err := common.UnmarshalTPM2B(srk[4:])
	if err != nil || len(rest) < 4 || binary.BigEndian.Uint32(rest) != 1 {
		return 0, nil, sdcreds.ErrFormat
	}
	spub, rest, err := common.UnmarshalTPM2B(rest[4:])
	if err != nil || len(rest) != 0 {
		return 0, nil, sdcreds.ErrFormat
	}
	if handle < firstPersistent || handle > lastPersistent {
		return 0, nil, sdcreds.ErrFormat
	}
	wantName, err := tpm2.ObjectName(spub)
	if err != nil || !bytes.Equal(wantName, name) {
		return 0, nil, sdcreds.ErrFormat
	}
	_, gotName, _, err := t.ReadPublic(handle)
	if err != nil {
		return 0, nil, classify(err)
	}
	if !bytes.Equal(gotName, name) {
		return 0, nil, sdcreds.ErrTPM2Key
	}
	// The session is salted to spub, whose Name was checked against the
	// pinned Name above, never to a public area the TPM (or a link to it)
	// returned: the Name alone does not authenticate that area.
	return handle, spub, nil
}

// rcIntegrity is TPM_RC_INTEGRITY, a format-one code: the object was not
// created under this primary, so it does not belong to this TPM.
const rcIntegrity = 0x1F

// classify maps go-tpm2 errors to this package's sentinels. The TPM's own
// message is kept, never any secret: no error here carries secret bytes.
func classify(err error) error {
	if errors.Is(err, tpm2.ErrPolicyMismatch) {
		return fmt.Errorf("%w (%v)", sdcreds.ErrPCRChanged, err)
	}
	var te *tpm2.TPMError
	if errors.As(err, &te) && te.RC&0x80 != 0 && te.RC&0x3F == rcIntegrity {
		return fmt.Errorf("%w (%v)", sdcreds.ErrTPM2Key, err)
	}
	return err
}
