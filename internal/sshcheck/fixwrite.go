package sshcheck

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/afsharid/pqcheck/internal/finding"
)

// backupDir is where backups and undo records go, inside the .ssh
// directory of the file they belong to.
const backupDir = "pqcheck-backup"

// manifest records one --apply so --undo can reverse exactly it.
type manifest struct {
	Version          int    `json:"version"`
	Target           string `json:"target"`
	Existed          bool   `json:"existed"`
	Mode             uint32 `json:"mode"`
	Backup           string `json:"backup,omitempty"` // file name in backupDir
	CreatedDir       bool   `json:"created_ssh_dir"`
	CreatedBackupDir bool   `json:"created_backup_dir"`
	Written          string `json:"written_sha256"`
	Time             string `json:"time"`
}

var errUnsafe = errors.New("pqcheck does not write this file")

// plainDir reports whether an Lstat mode is a directory and nothing else.
// A symlink is not. Nor is a Windows junction: since Go 1.23 (go.mod sets
// 1.26, so winsymlink=1) Lstat gives a mount point ModeIrregular and no
// ModeDir; with winsymlink=0 it gives ModeSymlink (os/types_windows.go).
func plainDir(m fs.FileMode) bool { return m.Type() == fs.ModeDir }

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// within reports whether p is dir or below it. Both are resolved paths.
func within(dir, p string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// checkTarget applies the write rules: <home>/.ssh/config, neither .ssh
// nor config a symlink, junction or other special file, the home one the
// clients use, not under any system config root, and on POSIX owned by
// the current user.
func (fx Fixer) checkTarget(ctx context.Context, p FixPlan) error {
	sshDir := filepath.Dir(p.Target)
	home := filepath.Dir(sshDir)
	eq := func(a, b string) bool {
		if scanGOOS == "windows" {
			return strings.EqualFold(a, b)
		}
		return a == b
	}
	if !eq(filepath.Base(p.Target), "config") || !eq(filepath.Base(sshDir), ".ssh") {
		return fmt.Errorf("%w: %s is not <home>/.ssh/config", errUnsafe, p.Target)
	}
	if fx.ConfigFile == "" {
		ok := false
		if acct, err := lookupAccountHome(); err == nil && sameDir(acct, home) {
			ok = true
		}
		for _, c := range p.Clients {
			if h, err := clientHome(ctx, c); err == nil && sameDir(h, home) {
				ok = true
			}
		}
		if !ok {
			return fmt.Errorf("%w: %s is not the home directory of this account or of the ssh clients", errUnsafe, home)
		}
	}
	rhome, err := filepath.EvalSymlinks(home)
	if err != nil {
		return fmt.Errorf("%w: home %s: %v", errUnsafe, home, err)
	}
	resolved := filepath.Join(rhome, ".ssh")
	if fi, err := os.Lstat(sshDir); err == nil {
		if !plainDir(fi.Mode()) {
			return fmt.Errorf("%w: %s is a symlink, junction or not a directory", errUnsafe, sshDir)
		}
		if !ownedByMe(fi) {
			return fmt.Errorf("%w: %s is not owned by the current user", errUnsafe, sshDir)
		}
		if resolved, err = filepath.EvalSymlinks(sshDir); err != nil || !within(rhome, resolved) {
			return fmt.Errorf("%w: %s resolves outside %s", errUnsafe, sshDir, rhome)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: %s: %v", errUnsafe, sshDir, err)
	}
	if fi, err := os.Lstat(p.Target); err == nil {
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%w: %s is a symlink or not a regular file (a symlinked dotfiles setup is not edited)", errUnsafe, p.Target)
		}
		if !ownedByMe(fi) {
			return fmt.Errorf("%w: %s is not owned by the current user", errUnsafe, p.Target)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: %s: %v", errUnsafe, p.Target, err)
	}
	for _, c := range p.Clients {
		roots, user := configRoots(c, "")
		for _, r := range roots {
			if r.path == user {
				continue
			}
			if rr, err := filepath.EvalSymlinks(filepath.Dir(r.path)); err == nil && within(rr, resolved) {
				return fmt.Errorf("%w: %s is under the system config directory %s", errUnsafe, p.Target, rr)
			}
		}
	}
	return nil
}

// atomicWrite replaces path with data through a temporary file in the same
// directory and a rename, so a failed write leaves the old file whole.
func atomicWrite(path string, data []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".pqcheck-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	fail := func(err error) error { f.Close(); os.Remove(tmp); return err }
	if err := f.Chmod(perm); err != nil {
		return fail(err)
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// createExcl writes a new file that must not exist yet.
func createExcl(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if err := f.Chmod(perm); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func mkdirOwn(dir string) (bool, error) {
	err := os.Mkdir(dir, 0o700)
	if errors.Is(err, os.ErrExist) {
		fi, err := os.Lstat(dir)
		if err != nil || !plainDir(fi.Mode()) {
			return false, fmt.Errorf("%w: %s is not a plain directory", errUnsafe, dir)
		}
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, os.Chmod(dir, 0o700)
}

// write makes the backup and the undo record, then writes the new file.
func (fx Fixer) write(p FixPlan) (manifest, string, error) {
	m := manifest{Version: 1, Target: p.Target, Existed: p.exists, Mode: uint32(p.mode), Written: sum(p.new)}
	ts := fx.now().UTC().Format("20060102T150405.000000000Z")
	m.Time = ts
	cur, err := os.ReadFile(p.Target)
	switch {
	case p.exists && (err != nil || !bytes.Equal(cur, p.old)):
		return m, "", fmt.Errorf("%w: %s changed after pqcheck read it", errUnsafe, p.Target)
	case !p.exists && !errors.Is(err, os.ErrNotExist):
		return m, "", fmt.Errorf("%w: %s appeared after pqcheck looked", errUnsafe, p.Target)
	}
	sshDir := filepath.Dir(p.Target)
	if m.CreatedDir, err = mkdirOwn(sshDir); err != nil {
		return m, "", err
	}
	bdir := filepath.Join(sshDir, backupDir)
	if m.CreatedBackupDir, err = mkdirOwn(bdir); err != nil {
		return m, "", err
	}
	if p.exists {
		m.Backup = "config." + ts + ".bak"
		if err := createExcl(filepath.Join(bdir, m.Backup), p.old, p.mode); err != nil {
			return m, "", err
		}
	}
	rec, _ := json.MarshalIndent(m, "", "  ")
	recPath := filepath.Join(bdir, "config."+ts+".json")
	if err := createExcl(recPath, append(rec, '\n'), 0o600); err != nil {
		return m, recPath, err
	}
	return m, recPath, atomicWrite(p.Target, p.new, p.mode)
}

// restore puts the file back as the manifest says it was and removes what
// --apply created. It reports the first failure.
func restore(m manifest, recPath string) error {
	sshDir := filepath.Dir(m.Target)
	bdir := filepath.Join(sshDir, backupDir)
	if m.Existed {
		old, err := os.ReadFile(filepath.Join(bdir, m.Backup))
		if err != nil {
			return err
		}
		if err := atomicWrite(m.Target, old, os.FileMode(m.Mode)); err != nil {
			return err
		}
		if got, err := os.ReadFile(m.Target); err != nil || !bytes.Equal(got, old) {
			return fmt.Errorf("%s does not read back as the backup", m.Target)
		}
		if err := os.Remove(filepath.Join(bdir, m.Backup)); err != nil {
			return err
		}
	} else if err := os.Remove(m.Target); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if recPath != "" {
		if err := os.Remove(recPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if m.CreatedBackupDir {
		_ = os.Remove(bdir) // only when empty
	}
	if m.CreatedDir {
		_ = os.Remove(sshDir) // only when empty
	}
	return nil
}

// discard removes what a failed write left beside an unchanged target.
func discard(m manifest, recPath string) error {
	sshDir := filepath.Dir(m.Target)
	bdir := filepath.Join(sshDir, backupDir)
	var first error
	for _, p := range []string{recPath, filepath.Join(bdir, m.Backup)} {
		if p == "" || p == bdir {
			continue
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) && first == nil {
			first = err
		}
	}
	if m.CreatedBackupDir {
		_ = os.Remove(bdir)
	}
	if m.CreatedDir {
		_ = os.Remove(sshDir)
	}
	return first
}

// confirm asks the clients, after the write: each must report reading the
// target, report protected, and give every named host with settings of its
// own the order it had before.
func (fx Fixer) confirm(ctx context.Context, p FixPlan) ([]finding.Finding, error) {
	var after []finding.Finding
	opts := fx.opts()
	for _, c := range p.Clients {
		if fx.ConfigFile == "" {
			u, err := UserConfig(ctx, c)
			if err != nil {
				return after, fmt.Errorf("%s: %v", c, err)
			}
			if u.How != Observed || !samePath(u.Path, p.Target) {
				return after, fmt.Errorf("%s does not report reading %s after the write", c, p.Target)
			}
		}
		f := auditClient(ctx, c, opts)
		after = append(after, f)
		if f.Status != finding.Protected {
			return after, fmt.Errorf("%s now reports %s (%s)", c, f.Status, firstNonEmpty(f.Evidence, f.Detail))
		}
		for h, before := range p.hosts[c] {
			if slices.Equal(before, p.defaults[c]) {
				continue // the host used the default; changing it is the point
			}
			r, err := Resolve(ctx, c, h, opts, noCanonicalize...)
			if err != nil || !slices.Equal(r.Kex, before) {
				return after, fmt.Errorf("%s changed the order of host %s, which has settings of its own", c, h)
			}
		}
	}
	return after, nil
}

// Apply writes each planned change, then asks the clients. A change they
// do not confirm is rolled back.
func (fx Fixer) Apply(ctx context.Context) int {
	plans, err := fx.Plan(ctx)
	if err != nil {
		fmt.Fprintln(fx.Out, "pqcheck fix --apply:", err)
		return FixExitNotDone
	}
	code := FixExitOK
	worse := func(c int) {
		if c > code {
			code = c
		}
	}
	for _, p := range plans {
		fx.printPlan(p)
		switch p.State {
		case FixRefused:
			worse(FixExitNotDone)
			continue
		case FixNothing:
			continue
		}
		if err := fx.checkTarget(ctx, p); err != nil {
			fmt.Fprintf(fx.Out, "  not written: %v\n", err)
			worse(FixExitNotDone)
			continue
		}
		m, recPath, err := fx.write(p)
		if err != nil {
			// The rename is the last step, so the target is as it was.
			fmt.Fprintf(fx.Out, "  not written: %v\n", err)
			if rerr := discard(m, recPath); rerr != nil {
				fmt.Fprintf(fx.Out, "  CHECK %s: removing the backup or undo record failed: %v\n", filepath.Dir(p.Target), rerr)
				worse(FixExitFileOp)
			}
			worse(FixExitNotDone)
			continue
		}
		after, cerr := fx.confirm(ctx, p)
		for _, f := range after {
			fmt.Fprintf(fx.Out, "  after:   [%s] %s: %s\n", f.Status, f.Client, firstNonEmpty(f.Evidence, f.Detail))
		}
		if cerr != nil {
			fmt.Fprintf(fx.Out, "  rolled back: %v\n", cerr)
			if rerr := restore(m, recPath); rerr != nil {
				fmt.Fprintf(fx.Out, "  CHECK %s: the rollback failed: %v; the undo record is %s\n", p.Target, rerr, recPath)
				worse(FixExitFileOp)
			} else {
				fmt.Fprintf(fx.Out, "  %s is as it was; to try by hand, put this line where it applies to hosts without their own settings: %s\n", p.Target, kexLine(p.Hybrids))
			}
			worse(FixExitNotDone)
			continue
		}
		if m.Existed {
			fmt.Fprintf(fx.Out, "  written; backup: %s\n", filepath.Join(filepath.Dir(p.Target), backupDir, m.Backup))
		} else {
			fmt.Fprintf(fx.Out, "  written; pqcheck created %s (no backup: there was no file)\n", p.Target)
		}
		fmt.Fprintln(fx.Out, "  undo with: pqcheck fix --undo")
	}
	fx.footer()
	return code
}

// latestRecord returns the newest undo record for target.
func latestRecord(target string) (manifest, string, error) {
	bdir := filepath.Join(filepath.Dir(target), backupDir)
	names, err := filepath.Glob(filepath.Join(bdir, "config.*.json"))
	if err != nil || len(names) == 0 {
		return manifest{}, "", os.ErrNotExist
	}
	sort.Strings(names)
	rec := names[len(names)-1]
	data, err := os.ReadFile(rec)
	if err != nil {
		return manifest{}, rec, err
	}
	var m manifest
	if err := json.Unmarshal(data, &m); err != nil || m.Version != 1 {
		return m, rec, fmt.Errorf("undo record %s is not one pqcheck wrote", rec)
	}
	if !samePath(m.Target, target) {
		return m, rec, fmt.Errorf("undo record %s names %s", rec, m.Target)
	}
	return m, rec, nil
}

// Undo restores the latest backup of each user config, byte for byte, or
// removes the file --apply created. It writes nothing over a file that
// changed since --apply wrote it.
func (fx Fixer) Undo(ctx context.Context) int {
	ts, err := fx.targets(ctx)
	if err != nil {
		fmt.Fprintln(fx.Out, "pqcheck fix --undo:", err)
		return FixExitNotDone
	}
	code, found := FixExitOK, false
	worse := func(c int) {
		if c > code {
			code = c
		}
	}
	for _, t := range ts {
		if t.err != nil {
			continue
		}
		m, rec, err := latestRecord(t.path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		found = true
		fmt.Fprintf(fx.Out, "ssh user config: %s\n", t.path)
		if err != nil {
			fmt.Fprintf(fx.Out, "  not restored: %v\n", err)
			worse(FixExitNotDone)
			continue
		}
		for _, dir := range []string{filepath.Dir(t.path), filepath.Join(filepath.Dir(t.path), backupDir)} {
			if fi, err := os.Lstat(dir); err != nil || !plainDir(fi.Mode()) {
				fmt.Fprintf(fx.Out, "  not restored: %s is not a plain directory\n", dir)
				worse(FixExitNotDone)
				goto next
			}
		}
		if fi, err := os.Lstat(t.path); err != nil || !fi.Mode().IsRegular() {
			fmt.Fprintf(fx.Out, "  not restored: %s is missing or not a regular file; the undo record is %s\n", t.path, rec)
			worse(FixExitNotDone)
			continue
		}
		if cur, err := os.ReadFile(t.path); err != nil || sum(cur) != m.Written {
			where := "pqcheck had created it, so there is no backup"
			if m.Existed {
				where = "the backup is " + filepath.Join(filepath.Dir(t.path), backupDir, m.Backup)
			}
			fmt.Fprintf(fx.Out, "  not restored: %s changed after pqcheck wrote it, so pqcheck leaves it alone; %s\n", t.path, where)
			worse(FixExitNotDone)
			continue
		}
		if err := restore(m, rec); err != nil {
			fmt.Fprintf(fx.Out, "  CHECK %s: restoring failed: %v; the undo record is %s\n", t.path, err, rec)
			worse(FixExitFileOp)
			continue
		}
		if m.Existed {
			fmt.Fprintf(fx.Out, "  restored from the backup of %s\n", m.Time)
		} else {
			fmt.Fprintf(fx.Out, "  removed: pqcheck had created it on %s\n", m.Time)
		}
	next:
	}
	if !found {
		var paths []string
		for _, t := range ts {
			if t.err == nil {
				paths = append(paths, filepath.Join(filepath.Dir(t.path), backupDir))
			}
		}
		fmt.Fprintf(fx.Out, "pqcheck fix --undo: no pqcheck backup found (looked in %s)\n", strings.Join(paths, ", "))
		return FixExitNotDone
	}
	return code
}
