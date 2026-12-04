package sshcheck

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// R4 of the review-1 audit: after a failed ReplaceFileW, pqcheck puts the
// old file back at the config's name only when it holds the bytes pqcheck
// read, and says what is where. When ReplaceFileW left both files at their
// names (docs/FACTS.md: "the replaced and replacement files will retain
// their original file names"), the config was not written, whatever is in
// it now.

const raced = "# another program wrote this\n"

// hookNames reports whether a hook's path argument names the test's file.
// pqcheck may spell the config with forward slashes on Windows (as ssh -G
// prints it), while the test builds it with filepath.Join.
func hookNames(p, want string) bool {
	return samePath(p, want)
}

// W2 of round S: a hook that compares path strings must not miss the
// config because of how its separators are spelled; the file it names may
// not exist at that moment.
func TestHookNames(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, ".ssh", "config")
	for _, p := range []string{cfg, filepath.ToSlash(cfg), dir + "/./.ssh//config"} {
		if !hookNames(p, cfg) {
			t.Errorf("hookNames(%q, %q) = false", p, cfg)
		}
	}
	if hookNames(filepath.Join(dir, ".ssh", "config2"), cfg) {
		t.Errorf("hookNames matches another file")
	}
}

// moveAway is a ReplaceFileW failure with ERROR_UNABLE_TO_MOVE_REPLACEMENT_2:
// the config is moved to the backup name and the replacement stays where
// it is. then, if set, runs after the move with the backup name.
func moveAway(then func(backup string)) func(replaced, replacement, backup string) error {
	return func(replaced, _, backup string) error {
		if err := os.Rename(replaced, backup); err != nil {
			return err
		}
		if then != nil {
			then(backup)
		}
		return errors.New("injected ERROR_UNABLE_TO_MOVE_REPLACEMENT_2")
	}
}

// FAKE ssh, every system, the Windows style. The file at the backup name
// is not the one pqcheck read: pqcheck puts nothing back, leaves it there
// and says so; the config stays missing and the backup --apply made is
// named.
func TestFixFakePutBackOnlyTheFileRead(t *testing.T) {
	windowsStyle(t)
	home, fx, out := oneFake(t)
	cfg := writeCfg(t, home, recOrig)
	var old string
	onReplaceWith(t, moveAway(func(backup string) {
		old = backup
		os.WriteFile(backup, []byte(raced), 0o600)
	}))
	code := fx.Apply(context.Background())
	if exists(cfg) {
		t.Errorf("pqcheck put %q at the config's name", readStr(t, cfg))
	}
	if !fileThere(old) || readStr(t, old) != raced {
		t.Errorf("the file at %s was not left as it was", old)
	}
	bdir := filepath.Join(home, ".ssh", backupDir)
	_, baks := records(t, bdir)
	if code != FixExitFileOp || len(baks) != 1 || readStr(t, baks[0]) != recOrig {
		t.Errorf("exit %d, backups %q", code, baks)
	}
	for _, w := range []string{old, "does not hold the file as it was", baks[0]} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("output lacks %q", w)
		}
	}
	if strings.Contains(out.String(), "the file as it was is "+old) {
		t.Errorf("output calls %s the file as it was", old)
	}
	if t.Failed() {
		t.Logf("output:\n%s", out)
	}
}

// FAKE ssh, every system, the Windows style. The old file is put back,
// then reads differently: pqcheck leaves what is there, names it and
// exits 3.
func TestFixFakePutBackThenChanged(t *testing.T) {
	windowsStyle(t)
	home, fx, out := oneFake(t)
	cfg := writeCfg(t, home, recOrig)
	onReplaceWith(t, moveAway(nil))
	old := linkFile
	linkFile = func(oldname, newname string) error {
		if !hookNames(newname, cfg) {
			return old(oldname, newname)
		}
		return os.WriteFile(newname, []byte(raced), 0o600)
	}
	t.Cleanup(func() { linkFile = old })
	code := fx.Apply(context.Background())
	if code != FixExitFileOp || readStr(t, cfg) != raced {
		t.Errorf("exit %d, config %q, want %d and left as %q", code, readStr(t, cfg), FixExitFileOp, raced)
	}
	if !strings.Contains(out.String(), "pqcheck leaves it as it is") || strings.Contains(out.String(), "is not back") {
		t.Errorf("output does not say what is at %s", cfg)
	}
	if t.Failed() {
		t.Logf("output:\n%s", out)
	}
}

// FAKE ssh, every system, the Windows style. Guard: on a file system
// without hard links the old file is renamed back.
func TestFixFakePutBackWithoutHardLinks(t *testing.T) {
	windowsStyle(t)
	home, fx, out := oneFake(t)
	cfg := writeCfg(t, home, recOrig)
	onReplaceWith(t, moveAway(nil))
	noLinks(t, syscall.ENOTSUP)
	code := fx.Apply(context.Background())
	temps, _ := filepath.Glob(filepath.Join(home, ".ssh", ".pqcheck-*"))
	if code != FixExitNotDone || readStr(t, cfg) != recOrig || len(temps) != 0 || !strings.Contains(out.String(), "pqcheck put the file back as it was") {
		t.Fatalf("exit %d, config %q, temporary files %q\n%s", code, readStr(t, cfg), temps, out)
	}
}

// FAKE ssh, every system, the Windows style. ReplaceFileW fails with both
// names kept after another program changed the config: the config was not
// written; --apply exits 1, names no file that does not exist and keeps no
// backup.
func TestFixFakeReplaceKeptNamesNotWritten(t *testing.T) {
	windowsStyle(t)
	home, fx, out := oneFake(t)
	cfg := writeCfg(t, home, recOrig)
	var old string
	onReplaceWith(t, func(replaced, _, backup string) error {
		old = backup
		os.WriteFile(replaced, []byte(raced), 0o600)
		return errors.New("injected ERROR_UNABLE_TO_REMOVE_REPLACED")
	})
	code := fx.Apply(context.Background())
	temps, _ := filepath.Glob(filepath.Join(home, ".ssh", ".pqcheck-*"))
	if code != FixExitNotDone || readStr(t, cfg) != raced || len(temps) != 0 {
		t.Errorf("exit %d, config %q, temporary files %q", code, readStr(t, cfg), temps)
	}
	if strings.Contains(out.String(), old) || !strings.Contains(out.String(), "not written") {
		t.Errorf("output names %s, which does not exist, or lacks \"not written\"", old)
	}
	if left := backupEntries(t, home); len(left) != 0 {
		t.Errorf("left %v", left)
	}
	if t.Failed() {
		t.Logf("output:\n%s", out)
	}
}

// FAKE ssh, every system, the Windows style. The same during --undo: the
// file changed after pqcheck wrote it; --undo exits 1 and keeps the record.
func TestFixFakeUndoReplaceKeptNamesNotRestored(t *testing.T) {
	windowsStyle(t)
	home, fx, out := oneFake(t)
	cfg := writeCfg(t, home, recOrig)
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("apply exit %d\n%s", code, out)
	}
	var old string
	onReplaceWith(t, func(replaced, _, backup string) error {
		old = backup
		os.WriteFile(replaced, []byte(raced), 0o600)
		return errors.New("injected ERROR_UNABLE_TO_REMOVE_REPLACED")
	})
	out.Reset()
	code := fx.Undo(context.Background())
	if code != FixExitNotDone || readStr(t, cfg) != raced || strings.Contains(out.String(), old) {
		t.Errorf("exit %d, config %q", code, readStr(t, cfg))
	}
	if left := backupEntries(t, home); len(left) != 2 {
		t.Errorf("backup and record not kept: %v", left)
	}
	if t.Failed() {
		t.Logf("output:\n%s", out)
	}
}

// FAKE ssh, every system, the Windows style. G3 of round S: --undo's
// ReplaceFileW fails part way. The CHECK line names the backup --apply
// made, the file to restore from by hand, with the undo record.
func TestFixFakeUndoPartialNamesBackup(t *testing.T) {
	windowsStyle(t)
	_, _, bdir, fx, out, _ := appliedOnce(t)
	rec, bak := onlyRecord(t, bdir)
	onReplaceWith(t, moveAway(func(backup string) {
		os.WriteFile(backup, []byte(raced), 0o600)
	}))
	out.Reset()
	if code := fx.Undo(context.Background()); code != FixExitFileOp {
		t.Errorf("exit %d, want %d", code, FixExitFileOp)
	}
	line := ""
	for _, l := range strings.Split(out.String(), "\n") {
		if strings.Contains(l, "CHECK") && strings.Contains(l, "restoring failed") {
			line = l
		}
	}
	if line == "" || !strings.Contains(line, "the backup is "+bak) || !strings.Contains(line, rec) {
		t.Errorf("the CHECK line does not name the backup %s and the record:\n%s", bak, out)
	}
}
