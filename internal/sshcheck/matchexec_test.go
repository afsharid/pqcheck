package sshcheck

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/afsharid/pqcheck/internal/finding"
)

// These tests run the real ssh clients found on this machine. A config
// whose "Match exec" would create a marker file must give unknown and leave
// no marker, for audit and for verify.

func matchExecConfig(t *testing.T) (cfg, marker string) {
	t.Helper()
	dir := t.TempDir()
	marker = filepath.ToSlash(filepath.Join(dir, "marker"))
	cfg = filepath.ToSlash(filepath.Join(dir, "config"))
	body := fmt.Sprintf("Match exec \"echo x > %s\"\n  KexAlgorithms curve25519-sha256\n", marker)
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg, marker
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func realClients(t *testing.T) []string {
	cs := Clients()
	if len(cs) == 0 {
		t.Skip("no ssh client on this machine")
	}
	return cs
}

func TestRealSSHMatchExecNeverRuns(t *testing.T) {
	for _, c := range realClients(t) {
		t.Run(c, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			// Positive control: ssh itself, run plainly, does create the
			// marker. Without it a passing test would prove nothing.
			cfg, marker := matchExecConfig(t)
			out, err := exec.CommandContext(ctx, c, "-F", cfg, "-G", placeholderA).CombinedOutput()
			if !exists(marker) {
				msg := fmt.Sprintf("control: %s -F cfg -G did not create the marker (err %v, output %q)", c, err, out)
				if runtime.GOOS == "windows" {
					t.Log(msg)
				} else {
					t.Fatal(msg)
				}
			}

			// The contract: audit and verify run no command.
			cfg, marker = matchExecConfig(t)
			fs := Audit(ctx, Options{ConfigFile: cfg, Clients: []string{c}})
			if len(fs) != 1 || fs[0].Status != finding.Unknown || !strings.Contains(fs[0].Detail, "Match exec") {
				t.Errorf("audit: got %+v", fs)
			}
			v := Verifier{Log: &strings.Builder{}, SSH: c, Options: Options{ConfigFile: cfg},
				Dial: func(context.Context, string, string) (net.Conn, error) {
					t.Error("verify dialled despite Match exec")
					return nil, net.ErrClosed
				}}
			if f := v.Verify(ctx, placeholderA); f.Status != finding.Unknown {
				t.Errorf("verify: got %+v", f)
			}
			if exists(marker) {
				t.Errorf("marker %s exists: a Match exec command ran", marker)
			}

			// The environment guard alone, without the prescan. On Windows'
			// own OpenSSH, Match exec uses system(), which may ignore it;
			// the result is logged there, required elsewhere.
			cfg, marker = matchExecConfig(t)
			fs = Audit(ctx, Options{ConfigFile: cfg, Clients: []string{c}, skipPrescan: true})
			held := len(fs) == 1 && fs[0].Status == finding.Unknown && !exists(marker)
			msg := fmt.Sprintf("environment guard alone for %s: held=%v, marker exists=%v, finding %+v", c, held, exists(marker), fs)
			if !held && runtime.GOOS != "windows" {
				t.Error(msg)
			} else {
				t.Log(msg)
			}

			// A config without Match exec still works under the guard.
			plain := filepath.ToSlash(filepath.Join(t.TempDir(), "plain"))
			// Shaped like Fedora's 50-redhat.conf: "Match final all" is not exec.
			if err := os.WriteFile(plain, []byte("Match final all\n  KexAlgorithms curve25519-sha256\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			fs = Audit(ctx, Options{ConfigFile: plain, Clients: []string{c}})
			if len(fs) != 1 || fs[0].Status != finding.Unprotected || fs[0].Evidence != "first preference: curve25519-sha256" {
				t.Errorf("plain config: got %+v", fs)
			}
		})
	}
}
