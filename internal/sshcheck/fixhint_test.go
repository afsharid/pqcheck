package sshcheck

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
)

// Item 11 of review 1: the undo hint after --apply --ssh X names --ssh X,
// quoted for the shell, and a refusal for several homes points at --ssh.

// FAKE ssh. The hint after --apply, with and without --ssh.
func TestFixFakeUndoHintNamesSSH(t *testing.T) {
	for _, ssh := range []string{"", "/fake/bin/ssh"} {
		t.Run("ssh="+ssh, func(t *testing.T) {
			home, fx, out := oneFake(t)
			writeCfg(t, home, recOrig)
			fx.SSH = ssh
			if code := fx.Apply(context.Background()); code != FixExitOK {
				t.Fatalf("exit %d\n%s", code, out)
			}
			want := "  undo with: pqcheck fix --undo\n"
			if ssh != "" {
				want = "  undo with: pqcheck fix --undo --ssh " + ssh + "\n"
			}
			if !strings.Contains(out.String(), want) {
				t.Fatalf("output lacks %q:\n%s", want, out)
			}
		})
	}
}

// Every system: the --ssh path in the hint is quoted for the shell of
// each system and never carries a raw control character.
func TestUndoHintQuoting(t *testing.T) {
	const fallback = "pqcheck fix --undo --ssh <the path you gave --apply --ssh>"
	for _, c := range []struct{ goos, ssh, want string }{
		{"linux", "/usr/bin/ssh", "pqcheck fix --undo --ssh /usr/bin/ssh"},
		{"linux", "/opt/my ssh/ssh", "pqcheck fix --undo --ssh '/opt/my ssh/ssh'"},
		{"linux", "/opt/it's/ssh", `pqcheck fix --undo --ssh '/opt/it'\''s/ssh'`},
		{"darwin", "/opt/$(touch x)/ssh", "pqcheck fix --undo --ssh '/opt/$(touch x)/ssh'"},
		{"linux", "/opt/a\x1b[31m/ssh", fallback},
		{"linux", "/opt/a\nb/ssh", fallback},
		{"linux", "/opt/a\u202eb/ssh", fallback},
		{"windows", `C:\OpenSSH\ssh.exe`, `pqcheck fix --undo --ssh C:\OpenSSH\ssh.exe`},
		{"windows", `C:\Program Files\Git\usr\bin\ssh.exe`, `pqcheck fix --undo --ssh "C:\Program Files\Git\usr\bin\ssh.exe"`},
		{"windows", `C:\it's\ssh.exe`, fallback},
		{"windows", `C:\a,b\ssh.exe`, `pqcheck fix --undo --ssh "C:\a,b\ssh.exe"`},
		{"windows", "C:\\x\u201d ; calc ; \u201c\\ssh.exe", fallback},
		{"windows", `C:\a b\`, fallback},
		{"windows", `C:\a$b\ssh.exe`, fallback},
		{"windows", `C:\100%\ssh.exe`, fallback},
		{"windows", "C:\\a`b\\ssh.exe", fallback},
	} {
		old := scanGOOS
		scanGOOS = c.goos
		got := Fixer{SSH: c.ssh}.undoHint()
		scanGOOS = old
		if got != c.want {
			t.Errorf("%s %q: %q, want %q", c.goos, c.ssh, got, c.want)
		}
		for _, r := range got {
			if unicode.IsControl(r) || !unicode.IsPrint(r) {
				t.Errorf("%s %q: the hint holds %U", c.goos, c.ssh, r)
			}
		}
	}
}

// Every system: when the paths are in more than one home, the refusal
// says to run fix with --ssh for one client.
func TestHomeMismatchSeveralHomes(t *testing.T) {
	a, b, c := t.TempDir(), t.TempDir(), t.TempDir()
	paths := []string{filepath.Join(a, ".ssh", "config"), filepath.Join(b, ".ssh", "config")}
	for _, env := range []string{a, c} {
		setEnvHome(t, env)
		msg := homeMismatch(paths)
		for _, want := range []string{"refused:", a, b, "more than one home", "--ssh <path>"} {
			if !strings.Contains(msg, want) {
				t.Errorf("HOME=%s: %q lacks %q", env, msg, want)
			}
		}
		// S8 of round S: HOME can name only one of the homes, so a
		// different HOME for every client is no way out; only --ssh is.
		if strings.Contains(msg, "run it again with HOME set to") {
			t.Errorf("HOME=%s: %q suggests a HOME for all the clients", env, msg)
		}
	}
}

// FAKE ssh. Two clients report different homes: --undo refuses and points
// at --ssh.
func TestFixFakeUndoSeveralHomesSuggestsSSH(t *testing.T) {
	other := &fakeClient{list: withHybrid, deflt: classicalFirst}
	home := fakeHome(t, map[string]*fakeClient{
		"/fake/a/ssh": {list: withHybrid, deflt: classicalFirst},
		"/fake/b/ssh": other,
	})
	other.home = t.TempDir()
	out := &strings.Builder{}
	fx := Fixer{Clients: []string{"/fake/a/ssh", "/fake/b/ssh"}, Out: out}
	if code := fx.Undo(context.Background()); code != FixExitNotDone {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, want := range []string{home, other.home, "--ssh <path>"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}
