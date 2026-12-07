package tpm2unseal_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/go-authn/sdcreds"
	"github.com/go-authn/sdcreds/tpm2unseal"
	"github.com/go-tpm2/tpm2"
)

// The oracle: credentials sealed by the REAL systemd-creds against a swtpm, then
// opened by this package alone. CI runs it in the interop image and sets
// TPM2_REQUIRE_SWTPM=1 so that a missing swtpm or systemd-creds FAILS the test.

const testMachineID = "0123456789abcdef0123456789abcdef\n"

type rig struct {
	t      *testing.T
	sd     string
	device string
	dir    string
	port   int
}

func need(t *testing.T) *rig {
	t.Helper()
	missing := func(what string, err error) {
		if os.Getenv("TPM2_REQUIRE_SWTPM") == "1" {
			t.Fatalf("%s is required (TPM2_REQUIRE_SWTPM=1): %v", what, err)
		}
		t.Skipf("%s is not installed: %v", what, err)
	}
	sw, err := exec.LookPath("swtpm")
	if err != nil {
		missing("swtpm", err)
	}
	sd, err := exec.LookPath("systemd-creds")
	if err != nil {
		missing("systemd-creds", err)
	}
	if b, _ := os.ReadFile("/etc/machine-id"); string(b) != testMachineID {
		if os.Getenv("TPM2_REQUIRE_SWTPM") == "1" {
			t.Fatal("/etc/machine-id is not the test machine id")
		}
		t.Skip("/etc/machine-id is not the test machine id")
	}
	dir := t.TempDir()
	port := freePort(t)
	ctrl := port + 1 // the swtpm TCTI reaches the control channel at port+1
	state := filepath.Join(dir, "tpm")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(sw, "socket", "--tpm2", "--tpmstate", "dir="+state,
		"--server", "type=tcp,bindaddr=127.0.0.1,port="+strconv.Itoa(port),
		"--ctrl", "type=tcp,bindaddr=127.0.0.1,port="+strconv.Itoa(ctrl),
		"--flags", "not-need-init,startup-clear")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	var last error
	for i := 0; i < 100; i++ {
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
		if err == nil {
			c.Close()
			last = nil
			break
		}
		last = err
		time.Sleep(100 * time.Millisecond)
	}
	if last != nil {
		t.Fatalf("swtpm did not start: %v", last)
	}
	secret := filepath.Join(dir, "credential.secret")
	t.Setenv("SYSTEMD_CREDENTIAL_SECRET", secret)
	r := &rig{t: t, sd: sd, dir: dir, port: port,
		device: fmt.Sprintf("swtpm:host=127.0.0.1,port=%d", port)}
	if out, err := exec.Command(sd, "setup").CombinedOutput(); err != nil {
		t.Fatalf("systemd-creds setup: %v: %s", err, out)
	}
	return r
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// seal runs the real systemd-creds and returns the binary credential.
func (r *rig) seal(plain []byte, args ...string) []byte {
	r.t.Helper()
	in := filepath.Join(r.dir, "in")
	out := filepath.Join(r.dir, "out")
	if err := os.WriteFile(in, plain, 0o600); err != nil {
		r.t.Fatal(err)
	}
	_ = os.Remove(out)
	full := append([]string{"--tpm2-device=" + r.device, "--name=foo"}, args...)
	full = append(full, "encrypt", in, out)
	cmd := exec.Command(r.sd, full...)
	cmd.Stdin = nil
	if b, err := cmd.CombinedOutput(); err != nil {
		r.t.Fatalf("systemd-creds %v: %v: %s", full, err, b)
	}
	text, err := os.ReadFile(out)
	if err != nil {
		r.t.Fatal(err)
	}
	blob, err := sdcreds.Unarmor(text)
	if err != nil {
		r.t.Fatal(err)
	}
	return blob
}

func (r *rig) opts(scope *sdcreds.Scope) sdcreds.DecryptOptions {
	name := "foo"
	return sdcreds.DecryptOptions{
		HostKey: sdcreds.HostKeyFile{},
		TPM2:    tpm2unseal.New(r.device),
		Name:    &name,
		Scope:   scope,
	}
}

func TestInteropRealSystemdCreds(t *testing.T) {
	r := need(t)
	plain := []byte("hunter2 \x00 with a NUL and a newline\n")
	scope := &sdcreds.Scope{UID: 1000, Username: "sdcreds-test"}
	cases := []struct {
		name  string
		args  []string
		id    string
		scope *sdcreds.Scope
	}{
		{"tpm2", []string{"--with-key=tpm2"}, "tpm2", nil},
		{"tpm2-pcr7", []string{"--with-key=tpm2", "--tpm2-pcrs=7"}, "tpm2", nil},
		{"tpm2-pcr0+7", []string{"--with-key=tpm2", "--tpm2-pcrs=0+7"}, "tpm2", nil},
		{"tpm2-nopcr", []string{"--with-key=tpm2", "--tpm2-pcrs="}, "tpm2", nil},
		{"host+tpm2", []string{"--with-key=host+tpm2", "--tpm2-pcrs=7"}, "host+tpm2", nil},
		{"host+tpm2-scoped", []string{"--with-key=host+tpm2", "--uid=1000"}, "host+tpm2", scope},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			blob := r.seal(plain, c.args...)
			h, err := sdcreds.Parse(blob)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if !h.ID.UsesTPM2() || h.TPM2 == nil {
				t.Fatalf("not a TPM2 credential: %s", h.ID)
			}
			t.Logf("id %s pinned=%v mask=%#x bank=%#x primary=%#x", h.ID, h.ID.PinnedSRK(), h.TPM2.PCRMask, h.TPM2.PCRBank, h.TPM2.PrimaryAlg)
			got, md, err := sdcreds.Decrypt(blob, r.opts(c.scope))
			if err != nil {
				t.Fatalf("decrypt: %v", err)
			}
			if !bytes.Equal(got, plain) {
				t.Fatalf("plaintext differs: %d bytes, want %d", len(got), len(plain))
			}
			if md.Name != "foo" {
				t.Fatalf("name %q", md.Name)
			}
			// a flipped byte in the sealed blob must be refused, not decrypted
			bad := append([]byte(nil), blob...)
			bad[len(bad)-1] ^= 1
			if _, _, err := sdcreds.Decrypt(bad, r.opts(c.scope)); err == nil {
				t.Fatal("a corrupted credential decrypted")
			}
		})
	}
}

func TestInteropPCRMismatch(t *testing.T) {
	r := need(t)
	blob := r.seal([]byte("secret"), "--with-key=tpm2", "--tpm2-pcrs=16")
	if _, _, err := sdcreds.Decrypt(blob, r.opts(nil)); err != nil {
		t.Fatalf("before the extend: %v", err)
	}
	tr, err := tpm2unseal.Open(r.device)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("changed"))
	err = tpm2.New(tr).PCRExtend(16, 0x000B, sum[:])
	tr.Close() // swtpm serves one client at a time: release it before decrypting again
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = sdcreds.Decrypt(blob, r.opts(nil))
	if !errors.Is(err, sdcreds.ErrPCRChanged) {
		t.Fatalf("got %v, want ErrPCRChanged", err)
	}
}

func TestInteropRefusals(t *testing.T) {
	r := need(t)
	blob := r.seal([]byte("secret"), "--with-key=tpm2")
	// no unsealer: a clear error, not a guess
	o := r.opts(nil)
	o.TPM2 = nil
	if _, _, err := sdcreds.Decrypt(blob, o); !errors.Is(err, sdcreds.ErrTPM2Unavailable) {
		t.Fatalf("got %v, want ErrTPM2Unavailable", err)
	}
	// a TPM that is not there
	o = r.opts(nil)
	o.TPM2 = tpm2unseal.New(fmt.Sprintf("swtpm:host=127.0.0.1,port=%d", freePort(t)))
	if _, _, err := sdcreds.Decrypt(blob, o); !errors.Is(err, sdcreds.ErrTPM2Unavailable) {
		t.Fatalf("got %v, want ErrTPM2Unavailable", err)
	}
}
