package sshcheck

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// These tests run the REAL ssh clients found on this machine against a
// config in a temporary <dir>/.ssh/config passed with -F. With -F, OpenSSH
// reads that file only, so no system config takes part (on macOS the
// crypto.conf line is absent) and the real home is never read or written.
// HOME is set to the temporary directory: fix refuses a config outside it.
// The file always sets a classical default, so audit starts unprotected.
// A client that lists no hybrid (Windows' own 9.5p2) is skipped and logged.
func TestFixRealSSHRoundTrip(t *testing.T) {
	for _, c := range realClients(t) {
		t.Run(c, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			hy, err := clientHybrids(ctx, c)
			if err != nil || len(hy) == 0 {
				t.Skipf("%s lists no hybrid (%v); nothing to fix", c, err)
			}
			named := "Host pqcheck-named.example\n    KexAlgorithms ecdh-sha2-nistp256\n"
			for name, body := range map[string]string{
				"global line and named host": "KexAlgorithms curve25519-sha256\n" + named,
				"named host then Host *":     named + "Host *\n    KexAlgorithms curve25519-sha256\n",
				"CRLF Host *":                "Host *\r\n    KexAlgorithms curve25519-sha256\r\n",
				"no final newline":           named + "Host *\n    KexAlgorithms curve25519-sha256",
			} {
				t.Run(name, func(t *testing.T) {
					dir := t.TempDir()
					cfg := writeFile(t, filepath.Join(dir, ".ssh", "config"), body)
					setEnvHome(t, dir)
					out := &strings.Builder{}
					fx := Fixer{Clients: []string{c}, ConfigFile: cfg, Out: out}
					roundtrip(t, dir, fx, out)
					t.Log(out.String())
					// The named host kept its own order while the default changed.
					if strings.Contains(body, "pqcheck-named") && !strings.Contains(out.String(), "after:   [protected]") {
						t.Errorf("no protected result:\n%s", out)
					}
				})
			}
			// "Match all" sets the default before the appended Host * block:
			// the real client still reports classical, so the write is undone.
			t.Run("rollback", func(t *testing.T) {
				dir := t.TempDir()
				cfg := writeFile(t, filepath.Join(dir, ".ssh", "config"), "Match all\n    KexAlgorithms curve25519-sha256\n")
				setEnvHome(t, dir)
				before := tree(t, dir)
				out := &strings.Builder{}
				fx := Fixer{Clients: []string{c}, ConfigFile: cfg, Out: out}
				if code := fx.Apply(ctx); code != FixExitNotDone || tree(t, dir) != before || !strings.Contains(out.String(), "rolled back") {
					t.Fatalf("exit %d\n%s", code, out)
				}
			})
		})
	}
}

// REAL ssh: the named host's own order is the same before and after.
func TestFixRealSSHNamedHost(t *testing.T) {
	for _, c := range realClients(t) {
		t.Run(c, func(t *testing.T) {
			ctx := context.Background()
			if hy, _ := clientHybrids(ctx, c); len(hy) == 0 {
				t.Skipf("%s lists no hybrid", c)
			}
			dir := t.TempDir()
			cfg := writeFile(t, filepath.Join(dir, ".ssh", "config"), "Host pqcheck-named.example\n    KexAlgorithms ecdh-sha2-nistp256\n\nHost *\n    KexAlgorithms curve25519-sha256\n")
			setEnvHome(t, dir)
			opts := Options{ConfigFile: cfg}
			before, err := Resolve(ctx, c, "pqcheck-named.example", opts, noCanonicalize...)
			if err != nil {
				t.Fatal(err)
			}
			out := &strings.Builder{}
			if code := (Fixer{Clients: []string{c}, ConfigFile: cfg, Out: out}).Apply(ctx); code != FixExitOK {
				t.Fatalf("exit %d\n%s", code, out)
			}
			after, err := Resolve(ctx, c, "pqcheck-named.example", opts, noCanonicalize...)
			if err != nil || strings.Join(after.Kex, ",") != strings.Join(before.Kex, ",") {
				t.Fatalf("named host before %q after %q (%v)", before.Kex, after.Kex, err)
			}
			if _, err := os.Stat(cfg); err != nil {
				t.Fatal(err)
			}
		})
	}
}
