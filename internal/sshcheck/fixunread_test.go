package sshcheck

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
)

// unreadable is a ReplaceFileW failure that keeps both names and leaves
// the config unreadable (mode 0000), so pqcheck cannot read it to check.
func unreadable(t *testing.T) func(replaced, replacement, backup string) error {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("mode 0000 does not stop reading on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root reads a file with mode 0000")
	}
	return func(replaced, _, _ string) error {
		if err := os.Chmod(replaced, 0); err != nil {
			return err
		}
		t.Cleanup(func() { os.Chmod(replaced, 0o600) })
		return errors.New("injected ERROR_SHARING_VIOLATION")
	}
}

// FAKE ssh, POSIX, the Windows style. D1 of round S: ReplaceFileW fails
// and the config cannot be read back. --apply says so with the real
// error, not that the file changed, and exits 1 as before.
func TestFixFakeApplyUnreadableAfterReplaceFailure(t *testing.T) {
	windowsStyle(t)
	home, fx, out := oneFake(t)
	writeCfg(t, home, recOrig)
	onReplaceWith(t, unreadable(t))
	code := fx.Apply(context.Background())
	if code != FixExitNotDone {
		t.Errorf("exit %d, want %d", code, FixExitNotDone)
	}
	for _, w := range []string{"injected ERROR_SHARING_VIOLATION", "could not read"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("output lacks %q", w)
		}
	}
	if strings.Contains(out.String(), "changed after pqcheck read it") {
		t.Error("output says the file changed")
	}
	if t.Failed() {
		t.Logf("output:\n%s", out)
	}
}

// FAKE ssh, POSIX, the Windows style. D1 of round S: the same for --undo,
// which says neither that the file changed after pqcheck wrote it.
func TestFixFakeUndoUnreadableAfterReplaceFailure(t *testing.T) {
	windowsStyle(t)
	_, _, _, fx, out, _ := appliedOnce(t)
	onReplaceWith(t, unreadable(t))
	out.Reset()
	code := fx.Undo(context.Background())
	if code != FixExitNotDone {
		t.Errorf("exit %d, want %d", code, FixExitNotDone)
	}
	for _, w := range []string{"injected ERROR_SHARING_VIOLATION", "could not read"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("output lacks %q", w)
		}
	}
	if strings.Contains(out.String(), "changed after pqcheck wrote it") {
		t.Error("output says the file changed")
	}
	if t.Failed() {
		t.Logf("output:\n%s", out)
	}
}
