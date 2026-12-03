package sshcheck

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

// manifestVersion is the only undo record version this pqcheck reads.
const manifestVersion = 2

// manifest records one --apply so --undo can reverse exactly it.
type manifest struct {
	Version          int    `json:"version"`
	Target           string `json:"target"`
	Existed          bool   `json:"existed"`
	Mode             uint32 `json:"mode"`             // permission bits only
	Backup           string `json:"backup,omitempty"` // config.<time>.bak, a file name in backupDir
	Original         string `json:"original_sha256,omitempty"`
	CreatedDir       bool   `json:"created_ssh_dir"`
	CreatedBackupDir bool   `json:"created_backup_dir"`
	Written          string `json:"written_sha256"`
	Time             string `json:"time"`
}

var (
	errUnsafe = errors.New("pqcheck does not write this file")
	// errChanged: the file is not what pqcheck last read or wrote; it was
	// left alone.
	errChanged = errors.New("changed")
	// errAppeared: a file pqcheck was about to create exists; it was left
	// alone.
	errAppeared = errors.New("appeared")
	// errRecord: an undo record or its backup is not one pqcheck accepts;
	// nothing was changed.
	errRecord = errors.New("undo record refused")
	// errPartial: a write in place failed and the old bytes could not be
	// put back.
	errPartial = errors.New("the write failed part way")
)

// beforeReplace runs right before the last check of the target and the
// replacement. Tests use it to change the file at that moment.
var beforeReplace = func(path string) {}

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
// clients use and, unless it is the account's, not in a Windows system
// directory, not under any system config root, and on POSIX owned by the
// current user.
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
	if err := systemHome(home, rhome); err != nil {
		return err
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

// systemHome refuses a home that is in or under a Windows system directory
// (systemRoots), unless it is this account's own home. names are other
// spellings of home, such as its resolved path.
func systemHome(home string, names ...string) error {
	roots := systemRoots()
	if len(roots) == 0 {
		return nil
	}
	if acct, err := lookupAccountHome(); err == nil && sameDir(acct, home) {
		return nil
	}
	for _, h := range append([]string{home}, names...) {
		if inSystemTree(h, roots) {
			return fmt.Errorf("%w: the home %s is in or under a Windows system directory and is not this account's profile", errUnsafe, home)
		}
	}
	return nil
}

// Write styles: how replaceFile puts new bytes in place.
const (
	styleCreate  = "create"   // no file yet: a temporary file, then a hard link that fails if the name exists
	styleRename  = "rename"   // POSIX: a temporary file, then a rename over the old one
	styleInPlace = "in place" // Windows: the existing file is truncated and rewritten, keeping its ACL and owner
)

func writeStyle(goos string, exists bool) string {
	switch {
	case !exists:
		return styleCreate
	case goos == "windows":
		return styleInPlace
	}
	return styleRename
}

// replaceFile puts data at path. want is the sha256 the file must still
// have right before the replacement, or "" when path must not exist. A
// file that differs is left alone (errChanged, errAppeared). The check and
// the replacement are two steps: an edit between them is not seen.
func replaceFile(path, want string, data []byte, perm os.FileMode) error {
	switch writeStyle(scanGOOS, want != "") {
	case styleCreate:
		return createNew(path, data, perm)
	case styleInPlace:
		return writeInPlace(path, want, data)
	}
	return renameOver(path, want, data, perm)
}

// writeTemp writes data to a new temporary file in dir, synced and closed.
func writeTemp(dir string, data []byte, perm os.FileMode) (string, error) {
	f, err := os.CreateTemp(dir, ".pqcheck-*.tmp")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	fail := func(err error) (string, error) { f.Close(); os.Remove(tmp); return "", err }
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
		return "", err
	}
	return tmp, nil
}

// expect checks that path is a regular file with the sha256 want.
func expect(path, want string) error {
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() {
		return errChanged
	}
	if cur, err := os.ReadFile(path); err != nil || sum(cur) != want {
		return errChanged
	}
	return nil
}

// renameOver replaces path through a temporary file in the same directory
// and a rename, so a failed write leaves the old file whole. The new file
// is a new inode: the old one's xattrs, POSIX ACL and hard links stay
// behind.
func renameOver(path, want string, data []byte, perm os.FileMode) error {
	tmp, err := writeTemp(filepath.Dir(path), data, perm)
	if err != nil {
		return err
	}
	beforeReplace(path)
	if err := expect(path, want); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// createNew makes path from a complete temporary file with a hard link,
// which fails when the name exists, so nothing that appeared meanwhile is
// overwritten.
func createNew(path string, data []byte, perm os.FileMode) error {
	tmp, err := writeTemp(filepath.Dir(path), data, perm)
	if err != nil {
		return err
	}
	beforeReplace(path)
	err = os.Link(tmp, path)
	os.Remove(tmp)
	if errors.Is(err, fs.ErrExist) {
		return errAppeared
	}
	return err
}

// writeInPlace rewrites the existing file through one handle: it reads the
// file, checks its sha256, truncates it and writes data, so the file keeps
// its ACL and owner. It is not atomic: if the write fails, it puts the old
// bytes back, and if that fails too it returns errPartial.
func writeInPlace(path, want string, data []byte) error {
	beforeReplace(path)
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() {
		return errChanged
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return errChanged
	}
	old, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	if sum(old) != want {
		return errChanged
	}
	if err := overwrite(f, data); err != nil {
		if rerr := overwrite(f, old); rerr != nil {
			return fmt.Errorf("%w: %v; putting the old bytes back failed too: %v", errPartial, err, rerr)
		}
		return err
	}
	return f.Close()
}

func overwrite(f *os.File, data []byte) error {
	if err := f.Truncate(0); err != nil {
		return err
	}
	if _, err := f.WriteAt(data, 0); err != nil {
		return err
	}
	return f.Sync()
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

// checkBackupDir: the backup directory is a plain directory and, on POSIX,
// owned by the current user and not writable by group or others. Windows
// ownership and ACLs are not checked (README).
func checkBackupDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil || !plainDir(fi.Mode()) {
		return fmt.Errorf("%w: %s is not a plain directory", errUnsafe, dir)
	}
	if scanGOOS == "windows" {
		return nil
	}
	if !ownedByMe(fi) {
		return fmt.Errorf("%w: %s is not owned by the current user", errUnsafe, dir)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: %s is writable by group or others (mode %v)", errUnsafe, dir, fi.Mode().Perm())
	}
	return nil
}

// write makes the backup and the undo record, then writes the new file
// unless the target changed since pqcheck read it.
func (fx Fixer) write(p FixPlan) (manifest, string, error) {
	m := manifest{Version: manifestVersion, Target: p.Target, Existed: p.exists, Mode: uint32(p.mode.Perm()), Written: sum(p.new)}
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
	if !m.CreatedBackupDir {
		if err := checkBackupDir(bdir); err != nil {
			return m, "", err
		}
	}
	want := ""
	if p.exists {
		m.Backup, m.Original, want = "config."+ts+".bak", sum(p.old), sum(p.old)
		if err := createExcl(filepath.Join(bdir, m.Backup), p.old, p.mode); err != nil {
			return m, "", err
		}
	}
	rec, _ := json.MarshalIndent(m, "", "  ")
	recPath := filepath.Join(bdir, "config."+ts+".json")
	if err := createExcl(recPath, append(rec, '\n'), 0o600); err != nil {
		return m, recPath, err
	}
	switch err := replaceFile(p.Target, want, p.new, p.mode); {
	case errors.Is(err, errChanged):
		return m, recPath, fmt.Errorf("%w: %s changed after pqcheck read it", errUnsafe, p.Target)
	case errors.Is(err, errAppeared):
		return m, recPath, fmt.Errorf("%w: %s appeared after pqcheck looked", errUnsafe, p.Target)
	default:
		return m, recPath, err
	}
}

// readBackup returns the backup of m if it is a regular file, on POSIX
// owned by the current user, with the sha256 the record names.
func readBackup(bdir string, m manifest) ([]byte, error) {
	bak := filepath.Join(bdir, m.Backup)
	fi, err := os.Lstat(bak)
	if err != nil {
		return nil, fmt.Errorf("%w: backup %s: %v", errRecord, bak, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: backup %s is a symlink or not a regular file", errRecord, bak)
	}
	if !ownedByMe(fi) {
		return nil, fmt.Errorf("%w: backup %s is not owned by the current user", errRecord, bak)
	}
	old, err := os.ReadFile(bak)
	if err != nil {
		return nil, fmt.Errorf("%w: backup %s: %v", errRecord, bak, err)
	}
	if sum(old) != m.Original {
		return nil, fmt.Errorf("%w: backup %s does not have the sha256 the undo record names", errRecord, bak)
	}
	return old, nil
}

// restore puts the file back as the manifest says it was and removes what
// --apply created. Right before it writes, the file must still be what
// --apply wrote (errChanged otherwise, nothing touched); the backup must
// pass readBackup (errRecord otherwise, nothing touched). It reports the
// first failure.
func restore(m manifest, recPath string) error {
	sshDir := filepath.Dir(m.Target)
	bdir := filepath.Join(sshDir, backupDir)
	if m.Existed {
		old, err := readBackup(bdir, m)
		if err != nil {
			return err
		}
		if err := replaceFile(m.Target, m.Written, old, os.FileMode(m.Mode).Perm()); err != nil {
			return err
		}
		if got, err := os.ReadFile(m.Target); err != nil || !bytes.Equal(got, old) {
			return fmt.Errorf("%s does not read back as the backup", m.Target)
		}
		if err := os.Remove(filepath.Join(bdir, m.Backup)); err != nil {
			return err
		}
	} else {
		beforeReplace(m.Target)
		if err := expect(m.Target, m.Written); err != nil {
			return err
		}
		if err := os.Remove(m.Target); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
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
		if errors.Is(err, errPartial) {
			fmt.Fprintf(fx.Out, "  CHECK %s: %v; backup: %s; the undo record is %s\n", p.Target, err, filepath.Join(filepath.Dir(p.Target), backupDir, m.Backup), recPath)
			worse(FixExitFileOp)
			continue
		}
		if err != nil {
			// The replacement is the last step, so the target is as it was.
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
			if rerr := restore(m, recPath); errors.Is(rerr, errChanged) {
				where := "pqcheck had created it, so there is no backup"
				if m.Existed {
					where = "backup: " + filepath.Join(filepath.Dir(p.Target), backupDir, m.Backup)
				}
				fmt.Fprintf(fx.Out, "  CHECK %s changed while pqcheck was confirming; %s; the line pqcheck wrote may still be in it; pqcheck left the file alone\n", p.Target, where)
				worse(FixExitFileOp)
			} else if rerr != nil {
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

// latestRecord returns the newest undo record for target. The record
// must be a regular file pqcheck could have written: version 2, naming
// target, the backup config.<time>.bak of its own file name (no path), the
// sha256 of the original, and permission bits only. Anything else is
// errRecord, and nothing is changed.
func latestRecord(target string) (manifest, string, error) {
	bdir := filepath.Join(filepath.Dir(target), backupDir)
	names, err := filepath.Glob(filepath.Join(bdir, "config.*.json"))
	if err != nil || len(names) == 0 {
		return manifest{}, "", os.ErrNotExist
	}
	sort.Strings(names)
	rec := names[len(names)-1]
	bad := func(why string) (manifest, string, error) {
		return manifest{}, rec, fmt.Errorf("%w: undo record %s %s", errRecord, rec, why)
	}
	if fi, err := os.Lstat(rec); err != nil || !fi.Mode().IsRegular() || !ownedByMe(fi) {
		return bad("is not a regular file owned by the current user")
	}
	data, err := os.ReadFile(rec)
	if err != nil {
		return bad(err.Error())
	}
	var m manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return bad("is not one pqcheck wrote: " + err.Error())
	}
	if m.Version != manifestVersion {
		return bad(fmt.Sprintf("has version %d; this pqcheck reads version %d only", m.Version, manifestVersion))
	}
	if !samePath(m.Target, target) {
		return bad("names " + m.Target)
	}
	ts := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(rec), "config."), ".json")
	switch {
	case m.Existed && m.Backup != "config."+ts+".bak":
		return bad(fmt.Sprintf("names the backup %q, not config.%s.bak", m.Backup, ts))
	case m.Existed && !isSHA256(m.Original):
		return bad("has no sha256 of the original")
	case !m.Existed && (m.Backup != "" || m.Original != ""):
		return bad("names a backup for a file pqcheck created")
	case m.Mode&^0o777 != 0:
		return bad(fmt.Sprintf("has mode %#o, which is more than permission bits", m.Mode))
	case !isSHA256(m.Written):
		return bad("has no sha256 of what pqcheck wrote")
	}
	return m, rec, nil
}

func isSHA256(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && strings.ToLower(s) == s
}

// undoTargets lists the user configs --undo looks at without letting ssh
// read any of them: a config ssh refuses is exactly when --undo is needed.
// They are <home>/.ssh/config for the account database's home and for the
// home each client reports with ssh -F none -G (which reads no config).
// With --ssh, the home that client reports, or the account's when it
// reports none. With ConfigFile, that file only.
func (fx Fixer) undoTargets(ctx context.Context) ([]string, error) {
	if fx.ConfigFile != "" {
		return []string{fx.ConfigFile}, nil
	}
	clients := fx.Clients
	if clients == nil {
		clients = Clients()
	}
	if fx.SSH != "" {
		if !slices.ContainsFunc(clients, func(c string) bool { return samePath(c, fx.SSH) }) && !isExecutable(fx.SSH) {
			return nil, fmt.Errorf("%s is not an executable file", fx.SSH)
		}
		clients = []string{fx.SSH}
	}
	var homes []string
	for _, c := range clients {
		if h, err := clientHome(ctx, c); err == nil {
			homes = append(homes, h)
		}
	}
	acct, aerr := lookupAccountHome()
	if aerr == nil && (fx.SSH == "" || len(homes) == 0) {
		homes = append([]string{acct}, homes...)
	}
	var out []string
	for _, h := range homes {
		p := filepath.Join(h, ".ssh", "config")
		if !slices.ContainsFunc(out, func(o string) bool { return samePath(o, p) }) {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("cannot tell the home directory: %v", aerr)
	}
	return out, nil
}

// Undo restores the latest backup of each user config, byte for byte, or
// removes the file --apply created. It writes nothing over a file that
// changed since --apply wrote it, and nothing from a record or backup it
// does not accept.
func (fx Fixer) Undo(ctx context.Context) int {
	paths, err := fx.undoTargets(ctx)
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
	for _, path := range paths {
		m, rec, err := latestRecord(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		found = true
		fmt.Fprintf(fx.Out, "ssh user config: %s\n", path)
		if err != nil {
			fmt.Fprintf(fx.Out, "  not restored: %v\n", err)
			worse(FixExitNotDone)
			continue
		}
		sshDir, bdir := filepath.Dir(path), filepath.Join(filepath.Dir(path), backupDir)
		if fi, err := os.Lstat(sshDir); err != nil || !plainDir(fi.Mode()) || !ownedByMe(fi) {
			fmt.Fprintf(fx.Out, "  not restored: %s is not a plain directory owned by the current user; the undo record is %s\n", sshDir, rec)
			worse(FixExitNotDone)
			continue
		}
		rhome, _ := filepath.EvalSymlinks(filepath.Dir(sshDir))
		if err := systemHome(filepath.Dir(sshDir), rhome); err != nil {
			fmt.Fprintf(fx.Out, "  not restored: %v; the undo record is %s\n", err, rec)
			worse(FixExitNotDone)
			continue
		}
		if err := checkBackupDir(bdir); err != nil {
			fmt.Fprintf(fx.Out, "  not restored: %v; the undo record is %s\n", err, rec)
			worse(FixExitNotDone)
			continue
		}
		if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() || !ownedByMe(fi) {
			fmt.Fprintf(fx.Out, "  not restored: %s is missing, not a regular file or not yours; the undo record is %s\n", path, rec)
			worse(FixExitNotDone)
			continue
		}
		switch err := restore(m, rec); {
		case errors.Is(err, errChanged):
			where := "pqcheck had created it, so there is no backup"
			if m.Existed {
				where = "the backup is " + filepath.Join(bdir, m.Backup)
			}
			fmt.Fprintf(fx.Out, "  not restored: %s changed after pqcheck wrote it, so pqcheck leaves it alone; %s\n", path, where)
			worse(FixExitNotDone)
			continue
		case errors.Is(err, errRecord):
			fmt.Fprintf(fx.Out, "  not restored: %v; the undo record is %s\n", err, rec)
			worse(FixExitNotDone)
			continue
		case err != nil:
			fmt.Fprintf(fx.Out, "  CHECK %s: restoring failed: %v; the undo record is %s\n", path, err, rec)
			worse(FixExitFileOp)
			continue
		}
		if m.Existed {
			fmt.Fprintf(fx.Out, "  restored from the backup of %s\n", m.Time)
		} else {
			fmt.Fprintf(fx.Out, "  removed: pqcheck had created it on %s\n", m.Time)
		}
	}
	if !found {
		var dirs []string
		for _, p := range paths {
			dirs = append(dirs, filepath.Join(filepath.Dir(p), backupDir))
		}
		fmt.Fprintf(fx.Out, "pqcheck fix --undo: no pqcheck backup found (looked in %s)\n", strings.Join(dirs, ", "))
		return FixExitNotDone
	}
	return code
}
