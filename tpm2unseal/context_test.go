package tpm2unseal

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-authn/sdcreds"
	"github.com/go-tpm2/tpm2"
)

// hangTPM is a TPM that never answers: Send blocks reading a pipe nobody
// writes, and Close closes the descriptor, which releases the read.
type hangTPM struct {
	r      *os.File
	sent   chan struct{}
	closes atomic.Int32
}

func newHangTPM(t *testing.T) *hangTPM {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	return &hangTPM{r: r, sent: make(chan struct{}, 1)}
}

func (h *hangTPM) Send([]byte) ([]byte, error) {
	h.sent <- struct{}{}
	_, err := h.r.Read(make([]byte, 1))
	return nil, err
}

func (h *hangTPM) Close() error { h.closes.Add(1); return h.r.Close() }

// recTPM records the commands that reach it.
type recTPM struct{ got [][]byte }

func (r *recTPM) Send(c []byte) ([]byte, error) { r.got = append(r.got, c); return []byte("ok"), nil }
func (r *recTPM) Close() error                  { return nil }

// Once ctx is done only FlushContext reaches the TPM, so a cancelled unseal
// stops asking yet releases what it holds.
func TestCtxTransportAfterCancelLetsOnlyFlushThrough(t *testing.T) {
	cmd := func(cc uint32) []byte {
		return binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint16(nil, 0x8001), 14), cc)
	}
	rec := &recTPM{}
	ctx, cancel := context.WithCancel(context.Background())
	tr := ctxTransport{rec, ctx}
	if _, err := tr.Send(cmd(0x153)); err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err := tr.Send(cmd(0x153)); !errors.Is(err, context.Canceled) {
		t.Errorf("a command after cancel: %v", err)
	}
	if _, err := tr.Send([]byte{1, 2}); !errors.Is(err, context.Canceled) {
		t.Errorf("a short command after cancel: %v", err)
	}
	if _, err := tr.Send(cmd(tpmCCFlushContext)); err != nil {
		t.Errorf("flush after cancel: %v", err)
	}
	if len(rec.got) != 2 {
		t.Errorf("%d commands reached the TPM, want 2 (the first and the flush)", len(rec.got))
	}
}

// closeTPM counts its closes.
type closeTPM struct{ closes atomic.Int32 }

func (c *closeTPM) Send([]byte) ([]byte, error) { return nil, nil }
func (c *closeTPM) Close() error                { c.closes.Add(1); return nil }

// A unseal that outlasts the grace period is not closed under before
// closeBound, so its deferred flushes can still go out when the TPM answers;
// the transport is closed once it ends.
func TestUnsealContextSlowCommandIsNotClosedUnder(t *testing.T) {
	c := &closeTPM{}
	release, started := make(chan struct{}), make(chan struct{})
	oldU, oldG, oldO := unsealFunc, cancelGrace, openTransport
	unsealFunc = func(*tpm2.TPM, *sdcreds.TPM2Params, []byte, []byte) ([]byte, error) {
		close(started)
		<-release
		return []byte("secret"), nil
	}
	cancelGrace = 10 * time.Millisecond
	openTransport = func(string) (Transport, error) { return c, nil }
	defer func() { unsealFunc, cancelGrace, openTransport = oldU, oldG, oldO }()
	blob := append(tb([]byte("a")), tb([]byte("b"))...)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-started; cancel() }()
	if _, err := New("").UnsealContext(ctx, &sdcreds.TPM2Params{Blob: blob}); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if n := c.closes.Load(); n != 0 {
		t.Fatalf("the transport was closed %d time(s) under a live unseal", n)
	}
	close(release)
	for i := 0; i < 200 && c.closes.Load() == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if c.closes.Load() == 0 {
		t.Error("the transport was never closed once the unseal ended")
	}
}

// A TPM that cannot be opened is ErrTPM2Unavailable.
func TestUnsealContextOpenFailure(t *testing.T) {
	old := openTransport
	openTransport = func(string) (Transport, error) { return nil, errors.New("no device") }
	defer func() { openTransport = old }()
	blob := append(tb([]byte("a")), tb([]byte("b"))...)
	_, err := New("").UnsealContext(context.Background(), &sdcreds.TPM2Params{Blob: blob})
	if !errors.Is(err, sdcreds.ErrTPM2Unavailable) {
		t.Fatalf("got %v", err)
	}
}

// A panic in the unseal comes back as an error, not a crash of the process.
func TestUnsealContextPanicBecomesAnError(t *testing.T) {
	oldU, oldO := unsealFunc, openTransport
	unsealFunc = func(*tpm2.TPM, *sdcreds.TPM2Params, []byte, []byte) ([]byte, error) { panic("boom") }
	openTransport = func(string) (Transport, error) { return &recTPM{}, nil }
	defer func() { unsealFunc, openTransport = oldU, oldO }()
	blob := append(tb([]byte("a")), tb([]byte("b"))...)
	if _, err := New("").UnsealContext(context.Background(), &sdcreds.TPM2Params{Blob: blob}); err == nil {
		t.Fatal("no error")
	}
}

// A secret that comes back within the grace period of a cancel is refused and
// wiped; one that comes back with ctx alive is returned.
func TestUnsealContextFinish(t *testing.T) {
	old, oldO := unsealFunc, openTransport
	openTransport = func(string) (Transport, error) { return &recTPM{}, nil }
	defer func() { unsealFunc, openTransport = old, oldO }()
	blob := append(tb([]byte("a")), tb([]byte("b"))...)
	secret := []byte("s3cret")
	cancelled := false
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	unsealFunc = func(*tpm2.TPM, *sdcreds.TPM2Params, []byte, []byte) ([]byte, error) {
		if cancelled {
			cancel()
		}
		return secret, nil
	}
	b, err := New("").UnsealContext(ctx, &sdcreds.TPM2Params{Blob: blob})
	if err != nil || string(b) != "s3cret" {
		t.Fatalf("alive: got %q, %v", b, err)
	}
	cancelled = true
	b, err = New("").UnsealContext(ctx, &sdcreds.TPM2Params{Blob: blob})
	if b != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: got %q, %v", b, err)
	}
	if !bytes.Equal(secret, make([]byte, len(secret))) {
		t.Errorf("the refused secret was not wiped: %q", secret)
	}
}

// A secret that arrives after the grace period is wiped, and the caller has
// already returned.
func TestUnsealContextWipesALateSecret(t *testing.T) {
	old, oldG := unsealFunc, cancelGrace
	release := make(chan struct{})
	secret := []byte("late-secret")
	unsealFunc = func(*tpm2.TPM, *sdcreds.TPM2Params, []byte, []byte) ([]byte, error) {
		<-release
		return secret, nil
	}
	cancelGrace = 10 * time.Millisecond
	wiped := make(chan struct{})
	oldW := wipeSecret
	wipeSecret = func(b []byte) { clear(b); close(wiped) }
	defer func() { unsealFunc, cancelGrace, wipeSecret = old, oldG, oldW }()
	oldO := openTransport
	openTransport = func(string) (Transport, error) { return &recTPM{}, nil }
	defer func() { openTransport = oldO }()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	blob := append(tb([]byte("a")), tb([]byte("b"))...)
	if b, err := New("").UnsealContext(ctx, &sdcreds.TPM2Params{Blob: blob}); b != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %q, %v", b, err)
	}
	close(release)
	select {
	case <-wiped:
	case <-time.After(5 * time.Second):
		t.Fatal("the late secret was never wiped")
	}
	if !bytes.Equal(secret, make([]byte, len(secret))) {
		t.Errorf("the late secret was not wiped: %q", secret)
	}
}

func settledGoroutines(want int) int {
	n := 0
	for i := 0; i < 200; i++ {
		if n = runtime.NumGoroutine(); n <= want {
			return n
		}
		time.Sleep(10 * time.Millisecond)
	}
	return n
}

// A TPM that never answers does not hold UnsealContext past its context: the
// transport (a real descriptor here) is closed, the blocked Send returns, and
// no goroutine is left behind.
func TestUnsealContextClosesAStuckTransport(t *testing.T) {
	h := newHangTPM(t)
	old, oldB := openTransport, closeBound
	openTransport = func(string) (Transport, error) { return h, nil }
	closeBound = 50 * time.Millisecond
	defer func() { openTransport, closeBound = old, oldB }()
	blob := append(tb([]byte("a")), tb([]byte("b"))...)
	base := runtime.NumGoroutine()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type res struct {
		b   []byte
		err error
	}
	done := make(chan res, 1)
	go func() {
		b, err := New("").UnsealContext(ctx, &sdcreds.TPM2Params{Blob: blob, PrimaryAlg: tpm2.AlgECC})
		done <- res{b, err}
	}()
	<-h.sent
	cancel()
	select {
	case r := <-done:
		if r.b != nil || !errors.Is(r.err, context.Canceled) {
			t.Fatalf("got %q, %v", r.b, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("UnsealContext ignored its context")
	}
	// The close runs beside the return: wait for the descriptor to go.
	var serr error
	for i := 0; i < 200; i++ {
		if _, serr = h.r.Stat(); serr != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if serr == nil { // Windows words a closed handle otherwise than os.ErrClosed
		t.Errorf("the descriptor is still open")
	}
	if h.closes.Load() == 0 {
		t.Error("the transport was never closed")
	}
	if n := settledGoroutines(base); n > base {
		t.Errorf("goroutines: %d after, %d before", n, base)
	}
}

// A done context never opens the TPM.
func TestUnsealContextDoneSkipsTheTPM(t *testing.T) {
	old := openTransport
	openTransport = func(string) (Transport, error) { t.Fatal("TPM opened"); return nil, nil }
	defer func() { openTransport = old }()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	blob := append(tb([]byte("a")), tb([]byte("b"))...)
	if _, err := New("").UnsealContext(ctx, &sdcreds.TPM2Params{Blob: blob}); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}
