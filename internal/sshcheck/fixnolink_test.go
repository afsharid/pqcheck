package sshcheck

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// R2 of the review-1 audit: on a file system without hard links (exFAT,
// FAT32, some SMB, FUSE and VM shares) the link that names the undo
// record fails, and every --apply stopped there.

// noLinks makes linkFile fail with errno, as such a file system does.
func noLinks(t *testing.T, errno error) {
	t.Helper()
	old := linkFile
	linkFile = func(oldname, newname string) error {
		return &os.LinkError{Op: "link", Old: oldname, New: newname, Err: errno}
	}
	t.Cleanup(func() { linkFile = old })
}

// partials lists the temporary record files left in bdir.
func partials(t *testing.T, bdir string) []string {
	t.Helper()
	return listDir(t, bdir, func(n string) bool { return strings.HasPrefix(n, ".partial-") })
}

// FAKE ssh. The link fails with ENOTSUP or EPERM: --apply writes the
// record with a rename instead, leaves no temporary file, and --undo
// restores the file.
func TestFixFakeRecordWithoutHardLinks(t *testing.T) {
	for name, errno := range map[string]error{"ENOTSUP": syscall.ENOTSUP, "EPERM": syscall.EPERM} {
		t.Run(name, func(t *testing.T) {
			home, fx, out := oneFake(t)
			cfg := writeCfg(t, home, recOrig)
			noLinks(t, errno)
			code := fx.Apply(context.Background())
			bdir := filepath.Join(home, ".ssh", backupDir)
			if code != FixExitOK {
				t.Fatalf("apply: exit %d, want 0\n%s", code, out)
			}
			recs, baks := records(t, bdir)
			if len(recs) != 1 || len(baks) != 1 {
				t.Fatalf("records %q, backups %q", recs, baks)
			}
			if p := partials(t, bdir); len(p) != 0 {
				t.Errorf("temporary record files left: %q", p)
			}
			out.Reset()
			if code := fx.Undo(context.Background()); code != FixExitOK || readStr(t, cfg) != recOrig {
				t.Fatalf("undo: exit %d, config %q\n%s", code, readStr(t, cfg), out)
			}
		})
	}
}

// FAKE ssh. Guard: a record of that name is already there. Whether the
// link fails because the name exists or because there are no hard links,
// it is not overwritten and the config is not written.
func TestFixFakeRecordNameTakenNotOverwritten(t *testing.T) {
	for name, errno := range map[string]error{"no seam": nil, "EPERM": syscall.EPERM} {
		t.Run(name, func(t *testing.T) {
			home, fx, out := oneFake(t)
			cfg := writeCfg(t, home, recOrig)
			bdir := filepath.Join(home, ".ssh", backupDir)
			if err := os.Mkdir(bdir, 0o700); err != nil {
				t.Fatal(err)
			}
			// oneFake's clock gives 12:00:01 to the first --apply.
			taken := filepath.Join(bdir, "config.20261203T120001.000000000Z.json")
			writeFile(t, taken, "mine\n")
			if errno != nil {
				noLinks(t, errno)
			}
			code := fx.Apply(context.Background())
			if code != FixExitNotDone {
				t.Errorf("exit %d, want %d\n%s", code, FixExitNotDone, out)
			}
			if got := readStr(t, taken); got != "mine\n" {
				t.Errorf("the record there was overwritten: %q", got)
			}
			if got := readStr(t, cfg); got != recOrig {
				t.Errorf("config written: %q", got)
			}
			if p := partials(t, bdir); len(p) != 0 {
				t.Errorf("temporary record files left: %q", p)
			}
		})
	}
}
