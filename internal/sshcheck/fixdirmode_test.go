package sshcheck

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Item 12 of review 1: on POSIX, fix, --apply and --undo refuse when
// ~/.ssh, or an existing pqcheck-backup, can be written by group or
// others. They write nothing, name the mode and the chmod that clears it,
// and exit 1.

// looseDirRun sets dir to mode after setup and runs r. It wants the
// refusal: exit 1, the directory, its mode and chmod go-w <dir> in the
// output, and nothing under home changed.
func looseDirRun(t *testing.T, r fixRun, fx Fixer, out *strings.Builder, home, dir string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(dir, mode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	if fi, err := os.Stat(dir); err != nil || modeBits(fi.Mode()) != modeBits(mode) {
		t.Skipf("the system did not set mode %04o on %s (%v)", modeBits(mode), dir, err)
	}
	before := snapshot(t, home)
	out.Reset()
	code := r.run(fx)
	if after := snapshot(t, home); after != before {
		t.Errorf("%s: home changed\nbefore:\n%s\nafter:\n%s", r.name, before, after)
	}
	if code != FixExitNotDone {
		t.Errorf("%s: exit %d, want %d\n%s", r.name, code, FixExitNotDone, out)
	}
	for _, want := range []string{"refused:", dir + " is writable by group or others", fmt.Sprintf("mode %04o", modeBits(mode)), "chmod go-w " + dir} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%s: output lacks %q:\n%s", r.name, want, out)
		}
	}
}

// modeBits is mode as chmod writes it, the setuid, setgid and sticky
// bits included.
func modeBits(m os.FileMode) uint32 {
	b := uint32(m.Perm())
	if m&os.ModeSetuid != 0 {
		b |= 0o4000
	}
	if m&os.ModeSetgid != 0 {
		b |= 0o2000
	}
	if m&os.ModeSticky != 0 {
		b |= 0o1000
	}
	return b
}

// setupFor gives a home with a user config; for undo it has been applied.
func setupFor(t *testing.T, r fixRun) (home string, fx Fixer, out *strings.Builder) {
	t.Helper()
	home, fx, out = oneFake(t)
	writeCfg(t, home, recOrig)
	if r.name == "undo" {
		if code := fx.Apply(context.Background()); code != FixExitOK {
			t.Fatalf("apply exit %d\n%s", code, out)
		}
	}
	return home, fx, out
}

// FAKE ssh, POSIX. ~/.ssh writable by group or others: refused.
func TestFixFakeLooseSSHDirRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes; Windows is out of scope (README)")
	}
	// S10 of round S: the setuid and setgid bits are in the mode shown.
	for _, mode := range []os.FileMode{0o770, 0o707, 0o777, 0o730 | os.ModeSticky, 0o777 | os.ModeSticky, 0o770 | os.ModeSetgid, 0o777 | os.ModeSetuid, 0o777 | os.ModeSetuid | os.ModeSetgid | os.ModeSticky} {
		for _, r := range fixRuns {
			t.Run(fmt.Sprintf("%04o/%s", modeBits(mode), r.name), func(t *testing.T) {
				home, fx, out := setupFor(t, r)
				looseDirRun(t, r, fx, out, home, filepath.Join(home, ".ssh"), mode)
			})
		}
	}
}

// FAKE ssh, POSIX. An existing pqcheck-backup writable by group or
// others: refused, the dry run included.
func TestFixFakeLooseBackupDirRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes; Windows is out of scope (README)")
	}
	for _, mode := range []os.FileMode{0o770, 0o707, 0o777} {
		for _, r := range fixRuns {
			t.Run(fmt.Sprintf("%04o/%s", modeBits(mode), r.name), func(t *testing.T) {
				home, fx, out := setupFor(t, r)
				bdir := filepath.Join(home, ".ssh", backupDir)
				if err := os.MkdirAll(bdir, 0o700); err != nil {
					t.Fatal(err)
				}
				looseDirRun(t, r, fx, out, home, bdir, mode)
			})
		}
	}
}

// FAKE ssh, POSIX. ~/.ssh is a symlink to a directory others can write:
// the dry run, which reads through the link, refuses and names the
// directory the link resolves to.
func TestFixFakeLooseSSHDirViaLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes; Windows is out of scope (README)")
	}
	home, fx, out := oneFake(t)
	real, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(real, "config"), recOrig)
	if err := os.Symlink(real, filepath.Join(home, ".ssh")); err != nil {
		t.Fatal(err)
	}
	looseDirRun(t, fixRuns[0], fx, out, home, real, 0o777)
}

// FAKE ssh, POSIX. 0700, 0750 and 0755 on ~/.ssh and pqcheck-backup pass:
// the dry run, --apply and --undo work.
func TestFixFakeTightDirsPass(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	for _, mode := range []os.FileMode{0o700, 0o750, 0o755} {
		t.Run(fmt.Sprintf("%04o", mode), func(t *testing.T) {
			home, fx, out := oneFake(t)
			cfg := writeCfg(t, home, recOrig)
			sshDir := filepath.Join(home, ".ssh")
			bdir := filepath.Join(sshDir, backupDir)
			os.Mkdir(bdir, 0o700)
			for _, d := range []string{sshDir, bdir} {
				if err := os.Chmod(d, mode); err != nil {
					t.Fatal(err)
				}
			}
			for _, r := range fixRuns {
				out.Reset()
				if code := r.run(fx); code != FixExitOK {
					t.Fatalf("%s: exit %d\n%s", r.name, code, out)
				}
			}
			if got := readStr(t, cfg); got != recOrig {
				t.Errorf("config %q after undo", got)
			}
		})
	}
}
