package tpm2unseal

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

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

func TestPinnedPrimaryRefusals(t *testing.T) {
	// None of these reaches the TPM, so a nil TPM proves it.
	handle := func(h uint32) []byte { return binary.BigEndian.AppendUint32(nil, h) }
	typ := func(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	for name, srk := range map[string][]byte{
		"empty":         nil,
		"short handle":  {0x81, 0, 0},
		"no name":       handle(0x81000001),
		"bad type":      join(handle(0x81000001), tb([]byte("n")), typ(2), tb([]byte("p"))),
		"short type":    join(handle(0x81000001), tb([]byte("n")), []byte{0, 0}),
		"no public":     join(handle(0x81000001), tb([]byte("n")), typ(1)),
		"trailing":      join(handle(0x81000001), tb([]byte("n")), typ(1), tb([]byte("p")), []byte{0}),
		"low handle":    join(handle(0x80FFFFFF), tb([]byte("n")), typ(1), tb([]byte("p"))),
		"transient":     join(handle(0x80000000), tb([]byte("n")), typ(1), tb([]byte("p"))),
		"name mismatch": join(handle(0x81000001), tb([]byte("n")), typ(1), tb([]byte("p"))),
	} {
		if _, _, err := pinnedPrimary(nil, srk); !errors.Is(err, sdcreds.ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestUnsealRefusals(t *testing.T) {
	if _, err := New("").Unseal(nil); !errors.Is(err, sdcreds.ErrInvalid) {
		t.Errorf("nil params: %v", err)
	}
	if _, err := New("").Unseal(&sdcreds.TPM2Params{Blob: []byte{1}}); !errors.Is(err, sdcreds.ErrFormat) {
		t.Errorf("bad blob: %v", err)
	}
	blob := append(tb([]byte("a")), tb([]byte("b"))...)
	for _, dev := range []string{"nonsense", "swtpm:port=0", "swtpm:bogus", "swtpm:color=red", "device:/nonexistent/tpm"} {
		_, err := New(dev).Unseal(&sdcreds.TPM2Params{Blob: blob})
		if !errors.Is(err, sdcreds.ErrTPM2Unavailable) {
			t.Errorf("%s: %v", dev, err)
		}
	}
}

func TestOpenParsing(t *testing.T) {
	for _, dev := range []string{"x", "tabrmd:", "mssim:host=h", "swtpm:host", "swtpm:port=70000", "swtpm:port=abc", "swtpm:path=/s"} {
		if tr, err := Open(dev); err == nil {
			tr.Close()
			t.Errorf("%q accepted", dev)
		}
	}
	// A path that is not a TPM is refused by the device layer.
	if tr, err := Open("/nonexistent/tpmrm0"); err == nil {
		tr.Close()
		t.Error("missing device accepted")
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
	if tr, err := Open("swtpm:port=" + port); err == nil {
		tr.Close()
		t.Error("dead port accepted")
	}
}
