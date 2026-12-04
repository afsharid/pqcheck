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

// U6 of round U: when pqcheck leaves the config alone, the message names
// the real failure: the file is missing, cannot be read (with the error),
// is not a regular file, or has other content. Only the last says
// "changed" on its own. Exit codes and what is written, removed or kept
// stay as they were.

// noRead skips where mode 0000 does not stop reading.
func noRead(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("mode 0000 does not stop reading on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root reads a file with mode 0000")
	}
}

// lock makes p unreadable until the test ends.
func lock(t *testing.T, p string) {
	t.Helper()
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(p, 0o600) })
}

func onWrite(t *testing.T, fn func(sshDir string)) {
	old := beforeWrite
	beforeWrite = fn
	t.Cleanup(func() { beforeWrite = old })
}

func says(t *testing.T, out string, want []string, never []string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
	for _, w := range never {
		if strings.Contains(out, w) {
			t.Errorf("output says %q:\n%s", w, out)
		}
	}
}

func TestFixFakeApplyUnreadableTarget(t *testing.T) {
	noRead(t)
	home, fx, out := oneFake(t)
	cfg := writeCfg(t, home, recOrig)
	onWrite(t, func(string) { lock(t, cfg) })
	if code := fx.Apply(context.Background()); code != FixExitNotDone {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if left := backupEntries(t, home); len(left) != 0 {
		t.Errorf("left %v", left)
	}
	os.Chmod(cfg, 0o600)
	if readStr(t, cfg) != recOrig {
		t.Errorf("config %q", readStr(t, cfg))
	}
	says(t, out.String(), []string{"pqcheck cannot read " + cfg, "permission denied"}, []string{"changed"})
}

func TestFixFakeUndoUnreadableTarget(t *testing.T) {
	noRead(t)
	_, cfg, bdir, fx, out, written := appliedOnce(t)
	rec, bak := onlyRecord(t, bdir)
	lock(t, cfg)
	if code := fx.Undo(context.Background()); code != FixExitNotDone {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if !exists(rec) || !exists(bak) {
		t.Errorf("record %v, backup %v", exists(rec), exists(bak))
	}
	os.Chmod(cfg, 0o600)
	if readStr(t, cfg) != string(written) {
		t.Errorf("config %q", readStr(t, cfg))
	}
	says(t, out.String(), []string{"not restored: pqcheck cannot read " + cfg, "permission denied", bak}, []string{"changed"})
}

// The rollback after a failed confirmation cannot read the file either.
func TestFixFakeRollbackUnreadableTarget(t *testing.T) {
	noRead(t)
	home, fx, out := oneFake(t)
	cfg := writeCfg(t, home, "Match all\n    KexAlgorithms curve25519-sha256\n")
	inner := runSSH
	locked := false
	runSSH = func(ctx context.Context, path string, args ...string) ([]byte, []byte, error) {
		if b, err := os.ReadFile(cfg); err == nil && !locked && strings.Contains(string(b), "^mlkem") {
			locked = true
			lock(t, cfg)
		}
		return inner(ctx, path, args...)
	}
	t.Cleanup(func() { runSSH = inner })
	if code := fx.Apply(context.Background()); code != FixExitFileOp {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if !locked {
		t.Fatal("the file was never written")
	}
	if n := len(backupEntries(t, home)); n != 2 {
		t.Fatalf("want the backup and the record kept, have %d\n%s", n, out)
	}
	says(t, out.String(), []string{"CHECK pqcheck cannot read " + cfg, "permission denied", "backup: "}, []string{"changed"})
}

// dirAt puts an empty directory where the config was.
func dirAt(t *testing.T, cfg string) {
	t.Helper()
	if err := os.Remove(cfg); err != nil {
		t.Error(err)
	}
	if err := os.Mkdir(cfg, 0o700); err != nil {
		t.Error(err)
	}
}

// W4 of round W. fix names the config as ssh reported reading it (the
// "(path observed)" line), in that form in every line of one run: Git for
// Windows' and Win32-OpenSSH's ssh print C:/Users/..., not the
// filepath.Join form (CI runs 47372616115 and 47368620998). The fake ssh
// here reports the path in a form no system's Join gives, so the
// expectation is checked against the form ssh printed on every system.
func TestFixFakeApplyTargetNotRegular(t *testing.T) {
	for name, spell := range map[string]func(string) string{
		"slash form":    filepath.ToSlash,
		"doubled slash": func(p string) string { return strings.Replace(filepath.ToSlash(p), "/.ssh/", "//.ssh/", 1) },
	} {
		t.Run(name, func(t *testing.T) {
			fc := &fakeClient{list: withHybrid, deflt: classicalFirst, spell: spell}
			home := fakeHome(t, map[string]*fakeClient{"/fake/bin/ssh": fc})
			out := &strings.Builder{}
			fx := Fixer{Clients: []string{"/fake/bin/ssh"}, Out: out, Now: func() time.Time { return time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC) }}
			cfg := writeCfg(t, home, recOrig)
			onWrite(t, func(string) { dirAt(t, cfg) })
			if code := fx.Apply(context.Background()); code != FixExitNotDone {
				t.Fatalf("exit %d\n%s", code, out)
			}
			if fi, err := os.Lstat(cfg); err != nil || !fi.IsDir() {
				t.Errorf("config: %v %v", fi, err)
			}
			if left := backupEntries(t, home); len(left) != 0 {
				t.Errorf("left %v", left)
			}
			says(t, out.String(), []string{spell(cfg) + " is not a regular file"}, nil)
		})
	}
}

func TestFixFakeUndoTargetNotRegular(t *testing.T) {
	t.Run("before undo", func(t *testing.T) {
		_, cfg, bdir, fx, out, _ := appliedOnce(t)
		rec, bak := onlyRecord(t, bdir)
		dirAt(t, cfg)
		if code := fx.Undo(context.Background()); code != FixExitNotDone || !exists(rec) || !exists(bak) {
			t.Fatalf("exit %d\n%s", code, out)
		}
		says(t, out.String(), []string{cfg + " is not a regular file"}, nil)
	})
	t.Run("right before the write", func(t *testing.T) {
		_, cfg, bdir, fx, out, _ := appliedOnce(t)
		rec, bak := onlyRecord(t, bdir)
		onReplace(t, func(p string) {
			if samePath(p, cfg) {
				dirAt(t, cfg)
			}
		})
		if code := fx.Undo(context.Background()); code != FixExitNotDone || !exists(rec) || !exists(bak) {
			t.Fatalf("exit %d\n%s", code, out)
		}
		says(t, out.String(), []string{cfg + " is not a regular file"}, nil)
	})
}

// --undo finds the file gone right before it writes: it is missing, not
// changed, and pqcheck creates nothing.
func TestFixFakeUndoTargetDeletedBeforeWrite(t *testing.T) {
	gone := func(t *testing.T, cfg string) {
		onReplace(t, func(p string) {
			if samePath(p, cfg) {
				os.Remove(cfg)
			}
		})
	}
	t.Run("pqcheck had backed it up", func(t *testing.T) {
		_, cfg, bdir, fx, out, _ := appliedOnce(t)
		rec, bak := onlyRecord(t, bdir)
		gone(t, cfg)
		if code := fx.Undo(context.Background()); code != FixExitNotDone || exists(cfg) || !exists(rec) || !exists(bak) {
			t.Fatalf("exit %d, config %v\n%s", code, exists(cfg), out)
		}
		says(t, out.String(), []string{cfg + " is missing", "copy " + bak + " to " + cfg + " by hand"}, []string{"changed"})
	})
	t.Run("pqcheck had created it", func(t *testing.T) {
		home, fx, out := oneFake(t)
		cfg := filepath.Join(home, ".ssh", "config")
		if code := fx.Apply(context.Background()); code != FixExitOK {
			t.Fatalf("apply exit %d\n%s", code, out)
		}
		recs, _ := records(t, filepath.Join(home, ".ssh", backupDir))
		out.Reset()
		gone(t, cfg)
		if code := fx.Undo(context.Background()); code != FixExitNotDone || exists(cfg) || len(recs) != 1 || !exists(recs[0]) {
			t.Fatalf("exit %d, config %v, records %q\n%s", code, exists(cfg), recs, out)
		}
		says(t, out.String(), []string{cfg + " is missing", "pqcheck had created it"}, []string{"changed", "by hand"})
	})
}
