package sshcheck

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// R7 of the review-1 audit: every line fix, --apply and --undo print
// passes paths and values from ssh, the environment and undo records
// through report.Escape, so a home or client name with ESC or U+202E
// cannot move the cursor, recolour the terminal or reorder the line.

const (
	oddHome   = "h\x1b[31m\u202eme"
	oddClient = "/fake/b\x1b]0;t\x07in/ssh"
)

// oddHomeHere is oddHome on this system. Windows file names cannot hold
// the characters 1 through 31, ESC among them ("Naming Files, Paths, and
// Namespaces", learn.microsoft.com), so there the home holds U+202E only;
// the client path, which is never created, keeps its ESC and BEL.
func oddHomeHere() string {
	if runtime.GOOS == "windows" {
		return "h\u202eme"
	}
	return oddHome
}

// oddFake is oneFake with the home and the client path above.
func oddFake(t *testing.T) (home string, fx Fixer, out *strings.Builder) {
	t.Helper()
	home = filepath.Join(t.TempDir(), oddHomeHere())
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	fakeAccountHome(t, home)
	setEnvHome(t, home)
	fc := &fakeClient{home: home, list: withHybrid, deflt: classicalFirst}
	old := runSSH
	runSSH = func(_ context.Context, path string, args ...string) ([]byte, []byte, error) {
		if path != oddClient {
			t.Fatalf("unexpected client %q", path)
		}
		o, e, err := fc.run(args...)
		return []byte(o), []byte(e), err
	}
	t.Cleanup(func() { runSSH = old })
	out = &strings.Builder{}
	n := 0
	fx = Fixer{Clients: []string{oddClient}, Out: out, Now: func() time.Time {
		n++
		return time.Date(2026, 12, 3, 12, 0, n, 0, time.UTC)
	}}
	return home, fx, out
}

// checkNoRaw fails on a raw ESC, BEL or U+202E in out and wants the
// escaped U+202E, so that the odd home was printed at all.
func checkNoRaw(t *testing.T, out string) {
	t.Helper()
	for _, r := range []string{"\x1b", "\x07", "\u202e"} {
		if strings.Contains(out, r) {
			t.Errorf("output holds a raw %q", r)
		}
	}
	if !strings.Contains(out, `\u202e`) {
		t.Errorf("output does not show the escaped name")
	}
	if t.Failed() {
		t.Logf("output:\n%s", out)
	}
}

func TestFixFakeOutputEscaped(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name  string
		posix bool
		run   func(t *testing.T, home string, fx Fixer, out *strings.Builder) int
	}{
		{"dry run", false, func(t *testing.T, home string, fx Fixer, out *strings.Builder) int {
			writeCfg(t, home, recOrig)
			return fx.Show(ctx)
		}},
		{"apply", false, func(t *testing.T, home string, fx Fixer, out *strings.Builder) int {
			writeCfg(t, home, recOrig)
			return fx.Apply(ctx)
		}},
		{"undo", false, func(t *testing.T, home string, fx Fixer, out *strings.Builder) int {
			writeCfg(t, home, recOrig)
			if code := fx.Apply(ctx); code != FixExitOK {
				t.Fatalf("apply exit %d\n%s", code, out)
			}
			out.Reset()
			return fx.Undo(ctx)
		}},
		{"undo stops at a bad record", false, func(t *testing.T, home string, fx Fixer, out *strings.Builder) int {
			cfg := writeCfg(t, home, recOrig)
			if code := fx.Apply(ctx); code != FixExitOK {
				t.Fatalf("apply exit %d\n%s", code, out)
			}
			writeFile(t, cfg, "KexAlgorithms curve25519-sha256,mlkem768x25519-sha256\n")
			if code := fx.Apply(ctx); code != FixExitOK {
				t.Fatalf("second apply exit %d\n%s", code, out)
			}
			// filepath.Glob would read "[31m" in the home as a pattern.
			bdir := filepath.Join(home, ".ssh", backupDir)
			es, err := os.ReadDir(bdir)
			if err != nil {
				t.Fatal(err)
			}
			var last string
			for _, e := range es {
				if strings.HasSuffix(e.Name(), ".json") && e.Name() > last {
					last = e.Name()
				}
			}
			cutShort(t, filepath.Join(bdir, last))
			out.Reset()
			return fx.Undo(ctx)
		}},
		{"not written", false, func(t *testing.T, home string, fx Fixer, out *strings.Builder) int {
			real := writeFile(t, filepath.Join(home, "dotfiles", "config"), recOrig)
			if err := os.Mkdir(filepath.Join(home, ".ssh"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, filepath.Join(home, ".ssh", "config")); err != nil {
				t.Skip("no symlinks:", err)
			}
			return fx.Apply(ctx)
		}},
		{"loose .ssh", true, func(t *testing.T, home string, fx Fixer, out *strings.Builder) int {
			writeCfg(t, home, recOrig)
			sshDir := filepath.Join(home, ".ssh")
			os.Chmod(sshDir, 0o777)
			t.Cleanup(func() { os.Chmod(sshDir, 0o700) })
			return fx.Apply(ctx)
		}},
		{"HOME differs", false, func(t *testing.T, home string, fx Fixer, out *strings.Builder) int {
			writeCfg(t, home, recOrig)
			setEnvHome(t, filepath.Join(t.TempDir(), "o\x1b[2J\u202eh"))
			return fx.Show(ctx)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.posix && runtime.GOOS == "windows" {
				t.Skip("POSIX modes")
			}
			home, fx, out := oddFake(t)
			c.run(t, home, fx, out)
			checkNoRaw(t, out.String())
		})
	}
}
