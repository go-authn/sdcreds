package tpm2unseal

import (
	"context"
	"errors"
	"os"
	"runtime"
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
	closes int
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

func (h *hangTPM) Close() error { h.closes++; return h.r.Close() }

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
	old := openTransport
	openTransport = func(string) (Transport, error) { return h, nil }
	defer func() { openTransport = old }()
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
	if _, err := h.r.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("the descriptor is still open: %v", err)
	}
	if h.closes != 1 {
		t.Errorf("transport closed %d times, want 1", h.closes)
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
