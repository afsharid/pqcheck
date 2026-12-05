package sshcheck

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// R5 of the review-1 audit: write checks an existing .ssh again when it
// starts, as checkBackupDir checks pqcheck-backup: a plain directory, owned
// by the current user and, on POSIX, not writable by group or others. A
// .ssh that became loose after Apply's checks gets no file.

// FAKE ssh, POSIX. .ssh becomes 0777 between Apply's checks and the write:
// --apply refuses, exits 1 and creates nothing in it.
func TestFixFakeSSHDirLooseAtWrite(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes; Windows is out of scope (README)")
	}
	home, fx, out := oneFake(t)
	cfg := writeCfg(t, home, recOrig)
	sshDir := filepath.Join(home, ".ssh")
	old := beforeWrite
	beforeWrite = func(string) { os.Chmod(sshDir, 0o777) }
	t.Cleanup(func() { beforeWrite = old; os.Chmod(sshDir, 0o700) })
	code := fx.Apply(context.Background())
	names := listDir(t, sshDir, func(string) bool { return true })
	hidden := listDir(t, sshDir, func(n string) bool { return strings.HasPrefix(n, ".") })
	if code != FixExitNotDone || readStr(t, cfg) != recOrig || len(names) != 1 || len(hidden) != 0 {
		t.Errorf("exit %d, config %q, .ssh holds %q and %q", code, readStr(t, cfg), names, hidden)
	}
	for _, w := range []string{"not written", sshDir + " is writable by group or others"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("output lacks %q", w)
		}
	}
	if t.Failed() {
		t.Logf("output:\n%s", out)
	}
}

// POSIX. undoChecks, the last directory check before --undo restores,
// refuses a .ssh writable by group or others, as it refuses one that is
// not the user's.
func TestUndoChecksLooseSSHDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes; Windows is out of scope (README)")
	}
	_, cfg, _, _, _, _ := appliedOnce(t)
	sshDir := filepath.Dir(cfg)
	if err := os.Chmod(sshDir, 0o777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(sshDir, 0o700) })
	found, err := undoChecks(cfg)
	if !found || !errors.Is(err, errUnsafe) {
		t.Fatalf("found %v, err %v; want errUnsafe", found, err)
	}
}
