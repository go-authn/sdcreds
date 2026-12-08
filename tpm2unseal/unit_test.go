package tpm2unseal

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/go-authn/sdcreds"
	"github.com/go-tpm2/tpm2"
)

// tb is a TPM2B: a big-endian 16-bit size and the bytes.
func tb(b []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
}

func TestSplitBlob(t *testing.T) {
	ok := append(tb([]byte("priv")), tb([]byte("pub"))...)
	priv, pub, err := splitBlob(ok)
	if err != nil || string(priv) != "priv" || string(pub) != "pub" {
		t.Fatalf("splitBlob: %q %q %v", priv, pub, err)
	}
	for name, blob := range map[string][]byte{
		"empty":         nil,
		"one byte":      {0},
		"short private": {0, 9, 1},
		"no public":     tb([]byte("priv")),
		"short public":  append(tb([]byte("priv")), 0, 9, 1),
	} {
		if _, _, err := splitBlob(blob); !errors.Is(err, sdcreds.ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
	var um *sdcreds.UnsupportedModeError
	if _, _, err := splitBlob(append(ok, 0)); !errors.As(err, &um) {
		t.Errorf("trailing byte: %v", err)
	}
}

func TestSelection(t *testing.T) {
	if s := selection(&sdcreds.TPM2Params{PCRBank: 0xB}); s != nil {
		t.Errorf("zero mask: %v", s)
	}
	s := selection(&sdcreds.TPM2Params{PCRMask: 1<<0 | 1<<7 | 1<<23, PCRBank: 0xC})
	if len(s) != 1 || s[0].Hash != 0xC || fmt.Sprint(s[0].PCRs) != "[0 7 23]" {
		t.Errorf("selection: %+v", s)
	}
	// Bits above 23 are not PCRs.
	if s := selection(&sdcreds.TPM2Params{PCRMask: 1 << 24, PCRBank: 0xB}); s != nil {
		t.Errorf("bit 24: %v", s)
	}
}

func TestClassify(t *testing.T) {
	if err := classify(tpm2.ErrPolicyMismatch); !errors.Is(err, sdcreds.ErrPCRChanged) {
		t.Errorf("policy mismatch: %v", err)
	}
	// TPM_RC_INTEGRITY, format one (0x80 | 0x1F).
	if err := classify(&tpm2.TPMError{RC: 0x9F}); !errors.Is(err, sdcreds.ErrTPM2Key) {
		t.Errorf("integrity: %v", err)
	}
	// The same low bits without the format-one bit are another code.
	other := &tpm2.TPMError{RC: 0x1F}
	if err := classify(other); err != error(other) {
		t.Errorf("format-zero 0x1F was remapped: %v", err)
	}
	plain := errors.New("plain")
	if classify(plain) != plain {
		t.Error("plain error was wrapped")
	}
}

// noPanic runs f and reports a panic as an assertion failure: a guard that
// is removed then fails by what it should have returned, not by a crash.
func noPanic(t *testing.T, what string, f func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%s: panicked instead of refusing: %v", what, r)
		}
	}()
	f()
}

var errSend = errors.New("scripted TPM failure")

// scriptTPM is a TPM transport that answers from a script and counts the
// commands it was sent; once the script is empty every command fails.
type scriptTPM struct {
	replies [][]byte
	sent    int
}

func (s *scriptTPM) Send([]byte) ([]byte, error) {
	s.sent++
	if len(s.replies) == 0 {
		return nil, errSend
	}
	r := s.replies[0]
	s.replies = s.replies[1:]
	return r, nil
}

// rpReply is a TPM2_ReadPublic response without sessions.
func rpReply(pub, name []byte) []byte {
	body := append(append(tb(pub), tb(name)...), tb(nil)...)
	r := binary.BigEndian.AppendUint16(nil, 0x8001)
	r = binary.BigEndian.AppendUint32(r, uint32(10+len(body)))
	r = binary.BigEndian.AppendUint32(r, 0)
	return append(r, body...)
}

// srkOf lays out a pinned-SRK field as systemd serializes it.
func srkOf(handle uint32, name []byte, typ uint32, spub []byte, tail ...byte) []byte {
	b := binary.BigEndian.AppendUint32(nil, handle)
	b = append(b, tb(name)...)
	b = binary.BigEndian.AppendUint32(b, typ)
	b = append(b, tb(spub)...)
	return append(b, tail...)
}

// A public area whose nameAlg is SHA-256, so ObjectName computes its Name.
var spubOK = []byte{0, 1, 0, 0x0B, 1, 2, 3, 4}

func TestPinnedPrimaryChecks(t *testing.T) {
	name, err := tpm2.ObjectName(spubOK)
	if err != nil {
		t.Fatal(err)
	}
	other := append([]byte(nil), name...)
	other[len(other)-1] ^= 1
	badAlg := []byte{0, 1, 0, 4, 9}
	// Every field is valid except the one named, so a removed check lets the
	// call through to the TPM, which the script counts.
	refused := map[string][]byte{
		"empty":                      nil,
		"short handle":               {0x81, 0, 0},
		"no name":                    binary.BigEndian.AppendUint32(nil, 0x81000001),
		"bad resource type":          srkOf(0x81000001, name, 2, spubOK),
		"short resource type":        append(append(binary.BigEndian.AppendUint32(nil, 0x81000001), tb(name)...), 0, 0),
		"no public":                  append(append(binary.BigEndian.AppendUint32(nil, 0x81000001), tb(name)...), 0, 0, 0, 1),
		"trailing byte":              srkOf(0x81000001, name, 1, spubOK, 0),
		"handle below persistent":    srkOf(0x80FFFFFF, name, 1, spubOK),
		"handle above persistent":    srkOf(0x82000000, name, 1, spubOK),
		"transient handle":           srkOf(0x80000000, name, 1, spubOK),
		"name of another public":     srkOf(0x81000001, other, 1, spubOK),
		"unsupported name algorithm": srkOf(0x81000001, name, 1, badAlg),
	}
	for what, srk := range refused {
		st := &scriptTPM{}
		noPanic(t, what, func() {
			_, _, err := pinnedPrimary(tpm2.New(st), srk)
			if !errors.Is(err, sdcreds.ErrFormat) {
				t.Errorf("%s: got %v, want ErrFormat", what, err)
			}
			if st.sent != 0 {
				t.Errorf("%s: %d command(s) reached the TPM", what, st.sent)
			}
		})
	}
	// The persistent range is inclusive at both ends: these reach the TPM,
	// whose failure is returned as it is.
	for _, h := range []uint32{0x81000000, 0x81000001, 0x81FFFFFF} {
		st := &scriptTPM{}
		_, _, err := pinnedPrimary(tpm2.New(st), srkOf(h, name, 1, spubOK))
		if !errors.Is(err, errSend) || errors.Is(err, sdcreds.ErrTPM2Key) || st.sent != 1 {
			t.Errorf("handle %#x: got %v after %d command(s)", h, err, st.sent)
		}
	}
	// The TPM must hold exactly the named object.
	srk := srkOf(0x81000001, name, 1, spubOK)
	st := &scriptTPM{replies: [][]byte{rpReply(spubOK, other)}}
	if _, _, err := pinnedPrimary(tpm2.New(st), srk); !errors.Is(err, sdcreds.ErrTPM2Key) {
		t.Errorf("another object at the handle: %v", err)
	}
	st = &scriptTPM{replies: [][]byte{rpReply(spubOK, name)}}
	h, pub, err := pinnedPrimary(tpm2.New(st), srk)
	if err != nil || h != 0x81000001 || !bytes.Equal(pub, spubOK) {
		t.Errorf("the named object: %#x %x %v", h, pub, err)
	}
	// The Name does not authenticate the public area the TPM returns: a
	// responder may answer the pinned Name with a key of its own. The session
	// must still be salted to the credential's own public area.
	evil := []byte{0, 1, 0, 0x0B, 9, 9, 9, 9}
	st = &scriptTPM{replies: [][]byte{rpReply(evil, name)}}
	_, pub, err = pinnedPrimary(tpm2.New(st), srk)
	if err != nil || !bytes.Equal(pub, spubOK) || bytes.Equal(pub, evil) {
		t.Errorf("a public area chosen by the TPM was used: %x %v", pub, err)
	}
}

// The first failing TPM command ends the unseal: nothing is sent after it.
func TestUnsealStopsAtTheFirstTPMFailure(t *testing.T) {
	name, _ := tpm2.ObjectName(spubOK)
	st := &scriptTPM{}
	_, err := unseal(tpm2.New(st), &sdcreds.TPM2Params{PinnedSRK: srkOf(0x81000001, name, 1, spubOK)}, nil, nil)
	if !errors.Is(err, errSend) || st.sent != 1 {
		t.Errorf("pinned SRK: got %v after %d command(s)", err, st.sent)
	}
	st = &scriptTPM{}
	_, err = unseal(tpm2.New(st), &sdcreds.TPM2Params{PrimaryAlg: tpm2.AlgECC}, nil, nil)
	if !errors.Is(err, errSend) || st.sent != 1 {
		t.Errorf("legacy primary: got %v after %d command(s)", err, st.sent)
	}
}

func TestUnsealRefusals(t *testing.T) {
	noPanic(t, "nil params", func() {
		if _, err := New("").Unseal(nil); !errors.Is(err, sdcreds.ErrInvalid) {
			t.Errorf("nil params: %v", err)
		}
	})
	if _, err := New("").Unseal(&sdcreds.TPM2Params{Blob: []byte{1}}); !errors.Is(err, sdcreds.ErrFormat) {
		t.Errorf("bad blob: %v", err)
	}
	blob := append(tb([]byte("a")), tb([]byte("b"))...)
	for _, dev := range []string{"nonsense", "swtpm:port=0", "swtpm:bogus", "swtpm:color=red", "device:/nonexistent/tpm"} {
		noPanic(t, dev, func() {
			_, err := New(dev).Unseal(&sdcreds.TPM2Params{Blob: blob})
			if !errors.Is(err, sdcreds.ErrTPM2Unavailable) {
				t.Errorf("%s: %v", dev, err)
			}
		})
	}
}

func TestOpenParsing(t *testing.T) {
	// Each refusal says which option it refused: another guard cannot stand in.
	for dev, want := range map[string]string{
		"x":                "unsupported TPM2 device",
		"tabrmd:":          "unsupported TPM2 device",
		"mssim:host=h":     "unsupported TPM2 device",
		"swtpm:host":       `bad swtpm option "host"`,
		"swtpm:port":       `bad swtpm option "port"`,
		"swtpm:port=0":     `bad swtpm port "0"`,
		"swtpm:port=70000": `bad swtpm port "70000"`,
		"swtpm:port=abc":   `bad swtpm port "abc"`,
		"swtpm:port=":      `bad swtpm port ""`,
		"swtpm:path=/s":    `unsupported swtpm option "path"`,
	} {
		noPanic(t, dev, func() {
			// A transport that is wrongly returned is not closed: it could be nil.
			if _, err := Open(dev); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%q: got %v, want %q", dev, err, want)
			}
		})
	}
	// A path that is not a TPM is refused by the device layer.
	noPanic(t, "missing device", func() {
		if _, err := Open("/nonexistent/tpmrm0"); err == nil {
			t.Error("missing device accepted")
		}
	})
}

// step is one Read of a fakeConn: bytes, or an error.
type step struct {
	data []byte
	err  error
}

// fakeConn is a net.Conn that fails where the test says; once its steps are
// used up every Read reports errDrained.
type fakeConn struct {
	net.Conn
	steps []step
	werr  error
}

var errDrained = errors.New("fakeConn drained")

func (f *fakeConn) Read(b []byte) (int, error) {
	if len(f.steps) == 0 {
		return 0, errDrained
	}
	s := f.steps[0]
	f.steps = f.steps[1:]
	if s.err != nil {
		return 0, s.err
	}
	return copy(b, s.data), nil
}
func (f *fakeConn) Write(b []byte) (int, error) { return len(b), f.werr }
func (f *fakeConn) SetDeadline(time.Time) error { return nil }
func (f *fakeConn) Close() error                { return nil }

// Every Send failure is the one its own check reports.
func TestSwtpmSendReportsItsOwnFailure(t *testing.T) {
	errW, errL, errB, errC := errors.New("write"), errors.New("length"), errors.New("body"), errors.New("code")
	u32 := func(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
	body := func(n int) step { return step{data: make([]byte, n)} }
	cases := []struct {
		name string
		c    *fakeConn
		is   error
		msg  string
	}{
		{"write", &fakeConn{werr: errW, steps: []step{{data: u32(10)}, body(10), {data: u32(0)}}}, errW, ""},
		{"length", &fakeConn{steps: []step{{err: errL}, {data: u32(10)}, body(10), {data: u32(0)}}}, errL, ""},
		{"body", &fakeConn{steps: []step{{data: u32(10)}, {err: errB}, {data: u32(0)}}}, errB, ""},
		{"code", &fakeConn{steps: []step{{data: u32(10)}, body(10), {err: errC}}}, errC, ""},
		{"transport code", &fakeConn{steps: []step{{data: u32(10)}, body(10), {data: u32(3)}}}, nil, "swtpm transport error 0x3"},
		{"size below header", &fakeConn{steps: []step{{data: u32(9)}, body(9), {data: u32(0)}}}, nil, "bad response size 9"},
		{"size above maximum", &fakeConn{steps: []step{{data: u32(maxResponse + 1)}, body(maxResponse + 1), {data: u32(0)}}}, nil, "bad response size 65537"},
	}
	for _, c := range cases {
		noPanic(t, c.name, func() {
			_, err := (&swtpm{c: c.c}).Send(make([]byte, 12))
			if c.is != nil && !errors.Is(err, c.is) {
				t.Errorf("%s: got %v, want %v", c.name, err, c.is)
			}
			if c.msg != "" && (err == nil || !strings.Contains(err.Error(), c.msg)) {
				t.Errorf("%s: got %v, want %q", c.name, err, c.msg)
			}
		})
	}
	// The size bounds are inclusive: a header-sized and a maximal response pass.
	for _, n := range []int{10, maxResponse} {
		c := &fakeConn{steps: []step{{data: u32(uint32(n))}, body(n), {data: u32(0)}}}
		if rsp, err := (&swtpm{c: c}).Send(make([]byte, 12)); err != nil || len(rsp) != n {
			t.Errorf("response of %d bytes: %d %v", n, len(rsp), err)
		}
	}
}

// serve answers one connection with the scripted bytes after reading one
// swtpm command frame; it reports the command the client sent.
func serve(t *testing.T, reply []byte) (addr string, got chan []byte) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	got = make(chan []byte, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		hdr := make([]byte, 9)
		if _, err := readFull(c, hdr); err != nil {
			return
		}
		cmd := make([]byte, binary.BigEndian.Uint32(hdr[5:]))
		if _, err := readFull(c, cmd); err != nil {
			return
		}
		got <- append(hdr, cmd...)
		_, _ = c.Write(reply)
	}()
	return l.Addr().String(), got
}

func readFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

func frame(rsp []byte, rc uint32) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(len(rsp)))
	b = append(b, rsp...)
	return binary.BigEndian.AppendUint32(b, rc)
}

func dial(t *testing.T, addr string) Transport {
	t.Helper()
	host, port, _ := net.SplitHostPort(addr)
	tr, err := Open("swtpm:host=" + host + ",port=" + port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	return tr
}

func TestSwtpmTransport(t *testing.T) {
	rsp := []byte{0x80, 1, 0, 0, 0, 10, 0, 0, 0, 0}
	addr, got := serve(t, frame(rsp, 0))
	tr := dial(t, addr)
	cmd := []byte{0x80, 1, 0, 0, 0, 12, 0, 0, 1, 0x44, 0, 0}
	out, err := tr.Send(cmd)
	if err != nil || !bytes.Equal(out, rsp) {
		t.Fatalf("Send: %x %v", out, err)
	}
	want := append([]byte{0, 0, 0, 8, 0, 0, 0, 0, byte(len(cmd))}, cmd...)
	if g := <-got; !bytes.Equal(g, want) {
		t.Errorf("frame sent %x, want %x", g, want)
	}
}

func TestSwtpmTransportRefusals(t *testing.T) {
	cmd := []byte{0x80, 1, 0, 0, 0, 12, 0, 0, 1, 0x44, 0, 0}
	for name, reply := range map[string][]byte{
		"nonzero code":   frame(make([]byte, 10), 3),
		"tiny response":  binary.BigEndian.AppendUint32(nil, 4),
		"huge response":  binary.BigEndian.AppendUint32(nil, 1<<31),
		"closed early":   nil,
		"truncated body": append(binary.BigEndian.AppendUint32(nil, 10), 1, 2),
		"no code":        append(binary.BigEndian.AppendUint32(nil, 10), make([]byte, 10)...),
	} {
		addr, _ := serve(t, reply)
		tr := dial(t, addr)
		if out, err := tr.Send(cmd); err == nil {
			t.Errorf("%s: accepted %x", name, out)
		}
	}
	// An oversized command is refused before it is sent.
	tr := dial(t, func() string { a, _ := serve(t, nil); return a }())
	if _, err := tr.Send(make([]byte, maxResponse+1)); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("oversized command: %v", err)
	}
	// A dead port is a dial error.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	_, port, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	noPanic(t, "dead port", func() {
		if _, err := Open("swtpm:port=" + port); err == nil {
			t.Error("dead port accepted")
		}
	})
}
