package sshcheck

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
)

// X2 of round X. ssh -G prints GlobalKnownHostsFile with "~" unexpanded,
// and ssh expands it when it connects with the account's home directory
// (pw_dir), not $HOME (docs/FACTS.md, "A home path with a space"). pqcheck
// must look where ssh reads.

// setHOME points $HOME (and %USERPROFILE%, which os.UserHomeDir reads on
// Windows) at dir.
func setHOME(t *testing.T, dir string) {
	t.Helper()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
}

// The account's home A holds an @revoked line for the server in
// .ssh/revoked; $HOME is B, which has no such file. ssh reads A's file and
// refuses the key.
func TestVerifyKnownHostsTildeIsAccountHome(t *testing.T) {
	s := startServer(t, hybrid)
	kh := knownHostsFile(t, s.line())
	a, b := t.TempDir(), t.TempDir()
	fakeAccountHome(t, a)
	setHOME(t, b)
	mkfile(t, filepath.Join(a, ".ssh", "revoked"), []byte("@revoked "+s.line()+"\n"))
	for _, k := range khKeys {
		before := s.accepted.Load()
		r := khList(t, s, k.key, kh+" ~/.ssh/revoked", "", false)
		if runtime.GOOS == "windows" {
			// Y6: on Windows "~" is unknown before connecting.
			wantNoConnection(t, k.key, s, before, r)
			continue
		}
		if r.f.Status == finding.Protected || !strings.Contains(r.f.Evidence, "@revoked") {
			t.Errorf("%s: status %s, evidence %q; want not protected and the revocation in the evidence", k.key, r.f.Status, r.f.Evidence)
		}
	}
}

// When the account database gives no home, pqcheck cannot tell where "~"
// is: unknown before any connection, and $HOME is not used instead.
func TestVerifyKnownHostsTildeNoAccountHome(t *testing.T) {
	s := startServer(t, hybrid)
	kh := knownHostsFile(t, s.line())
	fakeAccountHome(t, "")
	setHOME(t, t.TempDir())
	for _, k := range khKeys {
		before := s.accepted.Load()
		r := khList(t, s, k.key, kh+" ~/.ssh/revoked", "", false)
		wantNoConnection(t, k.key, s, before, r)
		if !strings.Contains(r.f.Detail, "home directory") {
			t.Errorf("%s: detail %q does not say the home directory could not be looked up", k.key, r.f.Detail)
		}
	}
}

// Guard: with the account's home and $HOME the same, the default pair an
// older ssh prints unexpanded is read as before.
func TestVerifyKnownHostsTildeDefaultPair(t *testing.T) {
	s := startServer(t, hybrid)
	a := t.TempDir()
	fakeAccountHome(t, a)
	setHOME(t, a)
	for _, k := range khKeys {
		mkfile(t, filepath.Join(a, ".ssh", k.name), []byte(s.line()+"\n"))
		before := s.accepted.Load()
		r := khList(t, s, k.key, "~/.ssh/"+k.name+" ~/.ssh/"+k.name+"2", "", false)
		if runtime.GOOS == "windows" {
			// Y6: on Windows "~" is unknown before connecting.
			wantNoConnection(t, k.key, s, before, r)
			continue
		}
		if r.f.Status != finding.Protected || r.dials != 1 {
			t.Errorf("%s: status %s, dials %d, detail %q; want protected", k.key, r.f.Status, r.dials, r.f.Detail)
		}
	}
}
