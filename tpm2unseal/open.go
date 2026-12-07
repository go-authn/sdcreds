package tpm2unseal

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/go-tpm2/common"
	"github.com/go-tpm2/devtpm"
)

// Open connects to the TPM named by device, which is one of:
//
//	"" or "auto"                    the kernel resource manager, /dev/tpmrm0
//	"/dev/tpmrm0"                   a device path
//	"device:/dev/tpmrm0"            the same, as a TCTI string
//	"swtpm:host=H,port=P"           a swtpm in its TCP server mode (defaults
//	                                127.0.0.1 and 2321), as systemd-creds
//	                                --tpm2-device accepts it
//
// Other TCTIs (tabrmd, mssim, libtpms) are refused: no guessing.
func Open(device string) (Transport, error) {
	switch {
	case device == "" || device == "auto":
		return openDev(devtpm.DefaultDevice)
	case strings.HasPrefix(device, "swtpm:"):
		return openSwtpm(strings.TrimPrefix(device, "swtpm:"))
	case strings.HasPrefix(device, "device:"):
		return openDev(strings.TrimPrefix(device, "device:"))
	case strings.HasPrefix(device, "/"):
		return openDev(device)
	}
	return nil, fmt.Errorf("unsupported TPM2 device %q: use a /dev path, device:PATH or swtpm:host=H,port=P", device)
}

// Transport is a TPM connection that can be closed.
type Transport interface {
	common.Transport
	io.Closer
}

// openDev opens a character device; the nil-pointer trap of returning a typed
// nil through an interface is avoided by checking the error first.
func openDev(path string) (Transport, error) {
	t, err := devtpm.Open(path)
	if err != nil {
		return nil, err
	}
	return t, nil
}

// openSwtpm parses "host=H,port=P" and dials with a bounded timeout.
func openSwtpm(opts string) (Transport, error) {
	host, port := "127.0.0.1", "2321"
	if opts != "" {
		for _, kv := range strings.Split(opts, ",") {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				return nil, fmt.Errorf("bad swtpm option %q", kv)
			}
			switch k {
			case "host":
				host = v
			case "port":
				if n, err := strconv.ParseUint(v, 10, 16); err != nil || n == 0 {
					return nil, fmt.Errorf("bad swtpm port %q", v)
				}
				port = v
			default:
				return nil, fmt.Errorf("unsupported swtpm option %q (host and port only)", k)
			}
		}
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 10*time.Second)
	if err != nil {
		return nil, err
	}
	return &swtpm{c: c}, nil
}

// swtpm speaks swtpm's TCP command protocol: TPM_SEND_COMMAND (8), locality,
// length and command out; length, response and a result code back.
type swtpm struct{ c net.Conn }

// maxResponse bounds a response: a TPM never answers with more than a few KiB.
const maxResponse = 1 << 16

const ioTimeout = 60 * time.Second

func (s *swtpm) Send(cmd []byte) ([]byte, error) {
	if len(cmd) > maxResponse {
		return nil, errors.New("tpm2unseal: command too large")
	}
	_ = s.c.SetDeadline(time.Now().Add(ioTimeout))
	hdr := make([]byte, 9, 9+len(cmd))
	binary.BigEndian.PutUint32(hdr, 8)
	binary.BigEndian.PutUint32(hdr[5:], uint32(len(cmd)))
	if _, err := s.c.Write(append(hdr, cmd...)); err != nil {
		return nil, err
	}
	var n [4]byte
	if _, err := io.ReadFull(s.c, n[:]); err != nil {
		return nil, err
	}
	sz := binary.BigEndian.Uint32(n[:])
	if sz < common.HeaderSize || sz > maxResponse {
		return nil, fmt.Errorf("tpm2unseal: bad response size %d", sz)
	}
	rsp := make([]byte, sz)
	if _, err := io.ReadFull(s.c, rsp); err != nil {
		return nil, err
	}
	var code [4]byte
	if _, err := io.ReadFull(s.c, code[:]); err != nil {
		return nil, err
	}
	if rc := binary.BigEndian.Uint32(code[:]); rc != 0 {
		return nil, fmt.Errorf("tpm2unseal: swtpm transport error %#x", rc)
	}
	return rsp, nil
}

func (s *swtpm) Close() error { return s.c.Close() }
