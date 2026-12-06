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
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/afsharid/pqcheck/internal/finding"
)

// backupDir is where backups and undo records go, inside the .ssh
// directory of the file they belong to.
const backupDir = "pqcheck-backup"

// manifestVersion is the only undo record version this pqcheck reads.
const manifestVersion = 2

// manifest records one --apply so --undo can reverse exactly it. Seq is
// a sequence number: one more than the highest Seq a readable record in
// the backup directory holds, and than the count of records there. Prior
// names every undo record that existed when this one was written. A
// record's name is a time, and a clock that went back names the newest
// run with an older name; Seq and Prior prove the order the names cannot.
type manifest struct {
	Version          int      `json:"version"`
	Seq              uint64   `json:"seq,omitempty"`
	Prior            []string `json:"prior,omitempty"`
	Target           string   `json:"target"`
	Existed          bool     `json:"existed"`
	Mode             uint32   `json:"mode"`             // permission bits only
	Backup           string   `json:"backup,omitempty"` // config.<time>.bak, a file name in backupDir
	Original         string   `json:"original_sha256,omitempty"`
	CreatedDir       bool     `json:"created_ssh_dir"`
	CreatedBackupDir bool     `json:"created_backup_dir"`
	Written          string   `json:"written_sha256"`
	Time             string   `json:"time"`
}

var (
	errUnsafe = errors.New("pqcheck does not write this file")
	// errChanged: the file is not what pqcheck last read or wrote; it was
	// left alone.
	errChanged = errors.New("changed")
	// errUnread: after a failed write the file could not be read to check
	// it; pqcheck did not write it and left it alone.
	errUnread = errors.New("pqcheck could not read the file to check it")
	// errNotRegular: the path holds no regular file (a directory, a link,
	// a device); it was left alone.
	errNotRegular = errors.New("not a regular file")
	// errAppeared: a file pqcheck was about to create exists; it was left
	// alone.
	errAppeared = errors.New("appeared")
	// errRecord: an undo record or its backup is not one pqcheck accepts;
	// nothing was changed.
	errRecord = errors.New("undo record refused")
	// errPartial: a write failed and pqcheck could not put the old file
	// back at its name.
	errPartial = errors.New("the write failed part way")
)

// beforeReplace runs right before the last check of the target and the
// replacement. Tests use it to change the file at that moment.
var beforeReplace = func(path string) {}

// beforeWrite runs when write starts, after every check of Apply and
// before write creates anything. Tests use it to change .ssh then.
var beforeWrite = func(sshDir string) {}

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
// spellings of home, such as its resolved path. On Windows it also refuses
// a home whose form winNorm does not know (a device or volume name, a
// drive-relative path): pqcheck cannot place it.
func systemHome(home string, names ...string) error {
	if acct, err := lookupAccountHome(); err == nil && sameDir(acct, home) {
		return nil
	}
	if scanGOOS == "windows" {
		for _, h := range append([]string{home}, names...) {
			if _, known := winNorm(h); !known {
				return fmt.Errorf("%w: pqcheck cannot tell whether the home %s is a system directory", errUnsafe, h)
			}
		}
	}
	roots := systemRoots()
	for _, h := range append([]string{home}, names...) {
		if inSystemTree(h, roots) {
			return fmt.Errorf("%w: the home %s is in or under a Windows system directory and is not this account's profile", errUnsafe, home)
		}
	}
	return nil
}

// Write styles: how replaceFile puts new bytes in place.
const (
	styleCreate  = "create"  // no file yet: a temporary file, then a hard link that fails if the name exists
	styleRename  = "rename"  // POSIX: a temporary file, then a rename over the old one
	styleReplace = "replace" // Windows: a temporary file, then ReplaceFileW, which keeps the replaced file's DACL
)

func writeStyle(goos string, exists bool) string {
	switch {
	case !exists:
		return styleCreate
	case goos == "windows":
		return styleReplace
	}
	return styleRename
}

// styleFor picks the write style on this system. Tests replace it to run
// the Windows style everywhere (replace_other.go).
var styleFor = func(exists bool) string { return writeStyle(scanGOOS, exists) }

// Test hooks: pinOpen opens the file pinFile saw; removeTemp removes a
// temporary file; tempWrite and exclWrite write the bytes of a file
// writeTemp and createExcl made; replaceWith is ReplaceFileW with a
// backup name and no flags (replace_windows.go).
var (
	pinOpen     = os.Open
	removeTemp  = os.Remove
	tempWrite   = (*os.File).Write
	exclWrite   = (*os.File).Write
	replaceWith = winReplace
)

// linkFile is os.Link. Tests replace it to act as a file system without
// hard links.
var linkFile = os.Link

// crashPoint runs at each step of a write between which pqcheck could
// die. Tests make it panic there to see what such a crash leaves.
var crashPoint = func(step string) {}

// replaceFile puts data at path. want is the sha256 the file must still
// have right before the replacement, or "" when path must not exist; id is
// the file as pqcheck checked it (nil: not checked), which path must still
// be. A file that differs is left alone (errChanged, errAppeared). The
// check and the replacement are two steps: an edit between them is not
// seen. Every error but errPartial means path is as it was. leftover names
// a temporary file pqcheck could not remove.
func replaceFile(path, want string, id os.FileInfo, data []byte, perm os.FileMode) (leftover string, err error) {
	switch styleFor(want != "") {
	case styleCreate:
		return createNew(path, data, perm)
	case styleReplace:
		return replaceOver(path, want, id, data, perm)
	}
	return renameOver(path, want, id, data, perm)
}

// writeTemp writes data to a new temporary file in dir, synced and closed,
// and returns its path. On an error the path returned is the temporary
// file it could not remove, or "".
func writeTemp(dir string, data []byte, perm os.FileMode) (string, error) {
	f, err := os.CreateTemp(dir, ".pqcheck-*.tmp")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	fail := func(err error) (string, error) { f.Close(); return dropTemp(tmp), err }
	if err := f.Chmod(perm); err != nil {
		return fail(err)
	}
	if _, err := tempWrite(f, data); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		return dropTemp(tmp), err
	}
	crashPoint("temp written")
	return tmp, nil
}

// expect checks that path is a regular file, the same file as id (unless
// id is nil), with the sha256 want. id must come from pinFile: os.SameFile
// then compares the file pqcheck read with the one at path now. The error
// says what it found: errMissing, a readErr, errNotRegular, or errChanged
// for another file or other content.
func expect(path, want string, id os.FileInfo) error {
	fi, err := os.Lstat(path)
	switch {
	case err != nil:
		return readFail(err)
	case !fi.Mode().IsRegular():
		return errNotRegular
	case id != nil && !os.SameFile(id, fi):
		return errChanged
	}
	cur, err := os.ReadFile(path)
	if err != nil {
		return readFail(err)
	}
	if sum(cur) != want {
		return errChanged
	}
	return nil
}

// readErr: pqcheck could not open, examine or read a file (permission,
// I/O, a Windows sharing violation); err says why. The file was left
// alone.
type readErr struct{ err error }

func (e readErr) Error() string { return "cannot read: " + e.err.Error() }
func (e readErr) Unwrap() error { return e.err }

// readFail sorts the error of a look at a file: a file that does not
// exist is errMissing (still os.ErrNotExist), any other is a readErr.
func readFail(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w (%w)", errMissing, err)
	}
	return readErr{err}
}

// leftAlone reports whether err is one of the reasons pqcheck leaves a
// file alone: missing, unreadable, not a regular file, or changed.
func leftAlone(err error) bool {
	var re readErr
	return errors.Is(err, errMissing) || errors.As(err, &re) || errors.Is(err, errNotRegular) || errors.Is(err, errChanged)
}

// why states such a reason for path; when ends the sentence, as in "after
// pqcheck read it". Only other content or another file is "changed" on
// its own.
func why(err error, path, when string) string {
	var re readErr
	switch {
	case errors.Is(err, errMissing):
		return path + " was removed " + when
	case errors.As(err, &re):
		return "pqcheck cannot read " + path + " (" + re.err.Error() + ")"
	case errors.Is(err, errNotRegular):
		return path + " is not a regular file now; it changed " + when
	}
	return path + " changed " + when
}

// pinFile returns the FileInfo and the bytes of the regular file at path,
// both from one read-only handle, after os.Lstat saw a regular file there
// and os.SameFile tied the two (a symlink swapped in between is refused
// as errChanged). A path that holds no regular file is errNotRegular; a
// failed look is sorted by readFail. A FileInfo from a handle carries the file's identity at
// once. One from os.Lstat on Windows keeps only the path, and os.SameFile
// later opens whatever is at that path then (os/stat_windows.go,
// os/types_windows.go; docs/FACTS.md), so it cannot tell that the file
// was replaced. The handle is closed on return, before any rename or
// removal: Windows refuses both on a file Go holds open.
func pinFile(path string) (os.FileInfo, []byte, error) {
	lfi, err := os.Lstat(path)
	if err != nil {
		return nil, nil, readFail(err)
	}
	if !lfi.Mode().IsRegular() {
		return nil, nil, errNotRegular
	}
	f, err := pinOpen(path)
	if err != nil {
		return nil, nil, readFail(err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, readFail(err)
	}
	if !fi.Mode().IsRegular() || !os.SameFile(lfi, fi) {
		return nil, nil, errChanged
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, nil, readFail(err)
	}
	return fi, data, nil
}

// dropTemp removes a temporary file and returns its path if that failed.
func dropTemp(tmp string) string {
	if err := removeTemp(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return tmp
	}
	return ""
}

// renameOver replaces path through a temporary file in the same directory
// and a rename, so a failed write leaves the old file whole. The new file
// is a new inode: the old one's xattrs, POSIX ACL, group and hard links
// stay behind.
func renameOver(path, want string, id os.FileInfo, data []byte, perm os.FileMode) (string, error) {
	tmp, err := writeTemp(filepath.Dir(path), data, perm)
	if err != nil {
		return tmp, err
	}
	beforeReplace(path)
	if err := expect(path, want, id); err != nil {
		return dropTemp(tmp), err
	}
	if err := os.Rename(tmp, path); err != nil {
		return dropTemp(tmp), err
	}
	crashPoint("renamed")
	return "", nil
}

// createNew makes path from a complete temporary file with a hard link,
// which fails when the name exists, so nothing that appeared meanwhile is
// overwritten.
func createNew(path string, data []byte, perm os.FileMode) (string, error) {
	tmp, err := writeTemp(filepath.Dir(path), data, perm)
	if err != nil {
		return tmp, err
	}
	beforeReplace(path)
	err = os.Link(tmp, path)
	crashPoint("linked")
	left := dropTemp(tmp)
	if errors.Is(err, fs.ErrExist) {
		return left, errAppeared
	}
	return left, err
}

// replaceOver is the Windows write: a complete temporary file in the
// same directory replaces path through ReplaceFileW, which keeps the
// replaced file's DACL, creation time, short name and named streams
// (docs/FACTS.md). The old file goes to a second temporary name, the
// backup ReplaceFileW takes, so that every documented failure leaves it
// at path or at that name; pqcheck then puts it back at path or says
// where it is (errPartial). There is no other way to write: when
// ReplaceFileW fails, the file is not written. A file with the read-only
// attribute is not written either.
func replaceOver(path, want string, id os.FileInfo, data []byte, perm os.FileMode) (string, error) {
	if fi, err := os.Lstat(path); err == nil && fi.Mode().Perm()&0o200 == 0 {
		return "", fmt.Errorf("%w: %s has the read-only attribute; clear it (attrib -r) if pqcheck may write it", errUnsafe, path)
	}
	dir := filepath.Dir(path)
	tmp, err := writeTemp(dir, data, perm)
	if err != nil {
		return tmp, err
	}
	beforeReplace(path)
	if err := expect(path, want, id); err != nil {
		return dropTemp(tmp), err
	}
	old, err := spareName(dir)
	if err != nil {
		return dropTemp(tmp), err
	}
	crashPoint("before replace")
	if err := replaceWith(path, tmp, old); err != nil {
		return putBackOld(path, want, tmp, old, err)
	}
	crashPoint("replaced")
	return dropTemp(old), nil
}

// spareName returns a name in dir, free right now, for ReplaceFileW's
// backup of the old file.
func spareName(dir string) (string, error) {
	f, err := os.CreateTemp(dir, ".pqcheck-*.old")
	if err != nil {
		return "", err
	}
	name := f.Name()
	f.Close()
	if err := os.Remove(name); err != nil {
		return "", err
	}
	return name, nil
}

// putBackOld handles a failed ReplaceFileW. When path still has the
// sha256 want, it is as it was. When ReplaceFileW kept both names (every
// documented error but ERROR_UNABLE_TO_MOVE_REPLACEMENT_2: "the replaced
// and replacement files will retain their original file names",
// docs/FACTS.md), the replacement tmp is still at its name and nothing is
// at old: whatever is at path now, pqcheck did not write it (errChanged,
// or errUnread when path cannot be read, with the read error).
// When path is gone and the old file is at old
// (ERROR_UNABLE_TO_MOVE_REPLACEMENT_2), it is put back only if it has the
// sha256 want, by a link (linkNew), which fails rather than replace a file
// that appeared at path. If path then reads differently, something else
// wrote it: pqcheck leaves it and says so. Anything else is errPartial,
// naming only files that are there.
func putBackOld(path, want, tmp, old string, rerr error) (string, error) {
	left := func() string {
		var l []string
		for _, p := range []string{tmp, old} {
			if d := dropTemp(p); d != "" {
				l = append(l, d)
			}
		}
		return strings.Join(l, " and ")
	}
	cur, rdErr := os.ReadFile(path)
	if rdErr == nil && sum(cur) == want {
		return left(), fmt.Errorf("%v; the file is as it was", rerr)
	}
	_, lerr := os.Lstat(path)
	oldThere := fileThere(old)
	switch {
	case lerr == nil && !oldThere && fileThere(tmp) && rdErr != nil:
		return left(), fmt.Errorf("%v; %w: %s (%v); ReplaceFileW left it and pqcheck's new file at their names, so pqcheck did not write it", rerr, errUnread, path, rdErr)
	case lerr == nil && !oldThere && fileThere(tmp):
		return left(), fmt.Errorf("%v; %s is not the file pqcheck read, and ReplaceFileW left it and pqcheck's new file at their names, so pqcheck did not write it (%w)", rerr, path, errChanged)
	case errors.Is(lerr, os.ErrNotExist) && oldThere:
		if b, err := os.ReadFile(old); err != nil || sum(b) != want {
			return dropTemp(tmp), fmt.Errorf("%w: %v; %s does not exist, and %s, where ReplaceFileW moved it, does not hold the file as it was, so pqcheck put nothing back and left %s as it is", errPartial, rerr, path, old, old)
		}
		if err := linkNew(old, path); err != nil {
			return dropTemp(tmp), fmt.Errorf("%w: %v; %s is not back (%v): the file as it was is %s; move it back by hand", errPartial, rerr, path, err, old)
		}
		if b, err := os.ReadFile(path); err == nil && sum(b) == want {
			return left(), fmt.Errorf("%v; pqcheck put the file back as it was", rerr)
		}
		// Something wrote path after the put-back. Removing it could
		// remove the only copy (after a rename) or another program's
		// file, so it stays, and so does old if it is still there.
		also := ""
		if fileThere(old) {
			also = fmt.Sprintf("; %s is also still there", old)
		}
		return dropTemp(tmp), fmt.Errorf("%w: %v; pqcheck put the file as it was back at %s, but it then no longer read as that file, so something else changed it; pqcheck leaves it as it is%s", errPartial, rerr, path, also)
	case oldThere:
		return dropTemp(tmp), fmt.Errorf("%w: %v; %s is not as it was; the file as it was may be %s", errPartial, rerr, path, old)
	}
	return dropTemp(tmp), fmt.Errorf("%w: %v; %s is not as it was, and ReplaceFileW left no file at its backup name", errPartial, rerr, path)
}

// createExcl writes a new file that must not exist yet. If it fails after
// creating the file, it removes that file: it is its own.
func createExcl(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	fail := func(err error) error { f.Close(); os.Remove(path); return err }
	if err := f.Chmod(perm); err != nil {
		return fail(err)
	}
	if _, err := exclWrite(f, data); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return err
	}
	return nil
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

// checkSSHDir: an existing .ssh is a plain directory owned by the current
// user and, on POSIX, not writable by group or others (looseDir). write
// and undoChecks apply it as their last look before they create or
// restore anything there; Apply and Undo checked it before, but .ssh may
// have been replaced or its mode changed since.
func checkSSHDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil || !plainDir(fi.Mode()) || !ownedByMe(fi) {
		return fmt.Errorf("%w: %s is not a plain directory owned by the current user", errUnsafe, dir)
	}
	if why := looseDir(dir); why != "" {
		return fmt.Errorf("%w: %s", errUnsafe, why)
	}
	return nil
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
	if why := looseDir(dir); why != "" {
		return fmt.Errorf("%w: %s", errUnsafe, why)
	}
	return nil
}

// looseDir says why, on POSIX, a directory group or others can write is
// refused: another user could replace or plant a file pqcheck shows,
// writes or restores there (a config, a backup, an undo record) between
// its checks and its write. It looks at the directory in use: a symlink is
// followed and the resolved directory named (--apply and --undo refuse
// the link itself). The sticky bit does not help: it stops others from
// removing or renaming what they do not own, not from creating a name
// that is missing. Ownership is checkTarget's, checkBackupDir's and
// undoChecks' rule. Windows reports no such mode bits; pqcheck reads no
// ACL there (README). "" means the rule passes or dir is not there.
func looseDir(dir string) string {
	if scanGOOS == "windows" {
		return ""
	}
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() || fi.Mode().Perm()&0o022 == 0 {
		return ""
	}
	if lfi, err := os.Lstat(dir); err == nil && lfi.Mode()&fs.ModeSymlink != 0 {
		if r, err := filepath.EvalSymlinks(dir); err == nil {
			dir = r
		}
	}
	// The mode as chmod and ls show it: setuid, setgid and sticky too.
	bits := uint32(fi.Mode().Perm())
	for _, b := range []struct {
		m fs.FileMode
		v uint32
	}{{fs.ModeSetuid, 0o4000}, {fs.ModeSetgid, 0o2000}, {fs.ModeSticky, 0o1000}} {
		if fi.Mode()&b.m != 0 {
			bits |= b.v
		}
	}
	arg, ok := shellArg(dir, scanGOOS)
	if !ok {
		arg = "<that directory>"
	}
	return fmt.Sprintf("%s is writable by group or others (mode %04o), so another user could change what pqcheck shows, writes or restores there; run chmod go-w %s, then pqcheck again", dir, bits, arg)
}

// looseDirs applies looseDir to the .ssh directory of each path and to its
// pqcheck-backup. fix, --apply and --undo print the refusal and stop
// before they show, write or restore anything.
func looseDirs(paths []string) string {
	for _, p := range paths {
		if p == "" {
			continue
		}
		sshDir := filepath.Dir(p)
		for _, d := range []string{sshDir, filepath.Join(sshDir, backupDir)} {
			if why := looseDir(d); why != "" {
				return "refused: " + why + ". pqcheck shows, writes and restores nothing until then."
			}
		}
	}
	return ""
}

// stampLayout is the time in the names of backups and undo records.
const stampLayout = "20060102T150405.000000000Z"

// write makes the backup and the undo record, then writes the new file
// unless the target changed since pqcheck read it. m.Backup and recPath
// are set only once this run has created them, so a failure never names a
// file someone else put there. leftover names a temporary file pqcheck
// could not remove.
func (fx Fixer) write(p FixPlan) (m manifest, recPath, leftover string, err error) {
	m = manifest{Version: manifestVersion, Target: p.Target, Existed: p.exists, Mode: uint32(p.mode.Perm()), Written: sum(p.new)}
	ts := fx.now().UTC().Format(stampLayout)
	m.Time = ts
	switch {
	case m.Mode == 0:
		return m, "", "", fmt.Errorf("%w: %s has no permission bits set", errUnsafe, p.Target)
	case p.exists && m.Mode&0o400 == 0:
		return m, "", "", fmt.Errorf("%w: %s is not readable by its owner (mode %#o)", errUnsafe, p.Target, m.Mode)
	}
	// id is the file pqcheck reads now, pinned (pinFile): the replacement
	// later writes only if that same file is still at the path.
	id, cur, err := pinFile(p.Target)
	switch {
	case p.exists && err != nil:
		return m, "", "", fmt.Errorf("%w: %s", errUnsafe, why(err, p.Target, "after pqcheck read it"))
	case p.exists && !bytes.Equal(cur, p.old):
		return m, "", "", fmt.Errorf("%w: %s changed after pqcheck read it", errUnsafe, p.Target)
	case !p.exists && !errors.Is(err, os.ErrNotExist):
		return m, "", "", fmt.Errorf("%w: %s appeared after pqcheck looked", errUnsafe, p.Target)
	}
	sshDir := filepath.Dir(p.Target)
	beforeWrite(sshDir)
	if m.CreatedDir, err = mkdirOwn(sshDir); err != nil {
		return m, "", "", err
	}
	if !m.CreatedDir {
		if err := checkSSHDir(sshDir); err != nil {
			return m, "", "", err
		}
	}
	bdir := filepath.Join(sshDir, backupDir)
	if m.CreatedBackupDir, err = mkdirOwn(bdir); err != nil {
		return m, "", "", err
	}
	if !m.CreatedBackupDir {
		if err := checkBackupDir(bdir); err != nil {
			return m, "", "", err
		}
	}
	// The record names the records already there, and a sequence number
	// above every readable one and above their count, so --undo can prove
	// which run was newest without trusting the names' times.
	ents, err := os.ReadDir(bdir)
	if err != nil {
		return m, "", "", fmt.Errorf("cannot list %s, so the undo record cannot name the records before it: %v", bdir, err)
	}
	var maxSeq uint64
	for _, e := range ents {
		if _, ok := recordStamp(e.Name()); !ok {
			continue
		}
		m.Prior = append(m.Prior, e.Name())
		var prev manifest
		prevPath := filepath.Join(bdir, e.Name())
		// A record that is not a small regular file holds no sequence
		// worth reading: skip it before opening, as with the records
		// json.Unmarshal cannot parse.
		fi, lerr := os.Lstat(prevPath)
		if lerr == nil && fi.Mode().IsRegular() && fi.Size() <= maxConfigSize {
			if data, rerr := os.ReadFile(prevPath); rerr == nil && json.Unmarshal(data, &prev) == nil && prev.Seq > maxSeq {
				maxSeq = prev.Seq
			}
		}
	}
	sort.Strings(m.Prior)
	base := maxSeq
	if uint64(len(m.Prior)) > base {
		base = uint64(len(m.Prior))
	}
	if base == math.MaxUint64 {
		return m, "", "", fmt.Errorf("cannot number the undo record: the sequence has no number left")
	}
	m.Seq = base + 1
	want := ""
	if p.exists {
		bak := "config." + ts + ".bak"
		if err := createExcl(filepath.Join(bdir, bak), p.old, p.mode); err != nil {
			return m, "", "", err
		}
		m.Backup, m.Original, want = bak, sum(p.old), sum(p.old)
	}
	rec, _ := json.MarshalIndent(m, "", "  ")
	recLeft, err := writeRecord(filepath.Join(bdir, "config."+ts+".json"), append(rec, '\n'))
	if err != nil {
		return m, "", recLeft, err
	}
	recPath = filepath.Join(bdir, "config."+ts+".json")
	leftover, err = replaceFile(p.Target, want, id, p.new, p.mode)
	if leftover == "" {
		leftover = recLeft
	}
	switch {
	case errors.Is(err, errUnread):
		err = fmt.Errorf("%w: %v", errUnsafe, err)
	case errors.Is(err, errAppeared):
		err = fmt.Errorf("%w: %s appeared after pqcheck looked", errUnsafe, p.Target)
	case leftAlone(err):
		err = fmt.Errorf("%w: %s", errUnsafe, why(err, p.Target, "after pqcheck read it"))
	}
	return m, recPath, leftover, err
}

// writeRecord writes an undo record under a temporary name that is not a
// record's (recordStamp), synced, and then gives it its name (linkNew): a
// record is never overwritten, and one cut short never carries a record's
// name. leftover names the temporary file if pqcheck could not remove it.
func writeRecord(path string, data []byte) (leftover string, err error) {
	dir := filepath.Dir(path)
	tmp := filepath.Join(dir, ".partial-"+filepath.Base(path))
	if err := createExcl(tmp, data, 0o600); err != nil {
		return "", err
	}
	err = linkNew(tmp, path)
	if rerr := os.Remove(tmp); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		leftover = tmp
	}
	if err != nil {
		return leftover, err
	}
	syncDir(dir)
	return leftover, nil
}

// linkNew gives the file at tmp the name path, which must not exist. A
// hard link does it and fails when the name exists. A file system without
// hard links (exFAT, FAT32, some SMB, FUSE and VM shares) refuses the
// link with another error; then, when path does not exist, a rename does
// it. The rename would replace a file that appeared at path between the
// check and the rename; that window is the cost of such a file system.
// An existing name is never replaced: fs.ErrExist is returned as it is.
// After a rename tmp no longer exists.
func linkNew(tmp, path string) error {
	err := linkFile(tmp, path)
	if err == nil || errors.Is(err, fs.ErrExist) {
		return err
	}
	if _, lerr := os.Lstat(path); !errors.Is(lerr, os.ErrNotExist) {
		return err
	}
	if rerr := os.Rename(tmp, path); rerr != nil {
		return fmt.Errorf("%v; renaming instead failed: %v", err, rerr)
	}
	return nil
}

// syncDir asks the system to make the names in dir durable. It is best
// effort: Windows cannot sync a directory handle, and the record is
// complete without it.
func syncDir(dir string) {
	if runtime.GOOS == "windows" {
		return
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

// readBackup returns the backup of m if it is a regular file, on POSIX
// owned by the current user, with the sha256 the record names. Each error
// names the backup and says what to do by hand about target.
func readBackup(bdir, target string, m manifest) ([]byte, error) {
	bak := filepath.Join(bdir, m.Backup)
	byHand := fmt.Sprintf("pqcheck left %s as it is", target)
	fi, err := os.Lstat(bak)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: the backup %s is missing; %s; restore it by hand from a copy of your own", errRecord, bak, byHand)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: the backup %s: %v; %s", errRecord, bak, err, byHand)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: the backup %s is a symlink or not a regular file; %s", errRecord, bak, byHand)
	}
	if !ownedByMe(fi) {
		return nil, fmt.Errorf("%w: the backup %s is not owned by the current user; %s", errRecord, bak, byHand)
	}
	old, err := os.ReadFile(bak)
	if err != nil {
		return nil, fmt.Errorf("%w: the backup %s: %v; %s", errRecord, bak, err, byHand)
	}
	if sum(old) != m.Original {
		return nil, fmt.Errorf("%w: the backup %s does not have the sha256 the undo record names, so it is not the file --apply backed up; %s; compare them by hand", errRecord, bak, byHand)
	}
	return old, nil
}

// errMissing: the file --apply changed is gone; --undo creates nothing.
var errMissing = errors.New("missing")

// restore puts target back as the manifest says it was and removes what
// --apply created. target is the path the caller checked; m.Target is
// only compared with it (latestRecord), never opened, so a record cannot
// point restore elsewhere. Every file operation is on target and on
// pqcheck-backup beside it. Right before it writes, target must still be
// what --apply wrote (errChanged otherwise, nothing touched); the backup
// must pass readBackup (errRecord otherwise, nothing touched). A target
// that is already as it was before --apply (it has the original's sha256,
// or --apply created it and it is gone) needs no write: restore removes
// the backup and the record and says so in done. A target --apply
// changed that is gone is errMissing, and nothing is created. It reports
// the first failure; leftover names a temporary file it could not remove.
func restore(m manifest, target, recPath string) (leftover, done string, err error) {
	sshDir := filepath.Dir(target)
	bdir := filepath.Join(sshDir, backupDir)
	// id pins the file at target now (pinFile); the replacement below
	// writes only if that same file, with the sha256 --apply wrote, is
	// still there.
	id, cur, err := pinFile(target)
	switch {
	case errors.Is(err, os.ErrNotExist) && !m.Existed:
		done = fmt.Sprintf("already undone: %s does not exist, as before --apply created it; pqcheck removed the undo record", target)
		return "", done, finish(m, sshDir, "", recPath)
	case err != nil:
		return "", "", err
	case m.Existed && sum(cur) == m.Original:
		bak := filepath.Join(bdir, m.Backup)
		done = fmt.Sprintf("already undone: %s has the content it had before --apply; pqcheck removed the backup and the undo record", target)
		if _, err := os.Lstat(bak); errors.Is(err, os.ErrNotExist) {
			done = fmt.Sprintf("already undone: %s has the content it had before --apply; pqcheck removed the undo record (the backup %s was already gone)", target, bak)
		}
		return "", done, finish(m, sshDir, bak, recPath)
	case sum(cur) != m.Written:
		return "", "", errChanged
	}
	if m.Existed {
		old, err := readBackup(bdir, target, m)
		if err != nil {
			return "", "", err
		}
		if leftover, err = replaceFile(target, m.Written, id, old, os.FileMode(m.Mode).Perm()); err != nil {
			return leftover, "", err
		}
		if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, old) {
			return leftover, "", fmt.Errorf("%s does not read back as the backup", target)
		}
		return leftover, "", finish(m, sshDir, filepath.Join(bdir, m.Backup), recPath)
	}
	beforeReplace(target)
	if err := expect(target, m.Written, id); err != nil {
		return "", "", err
	}
	if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", "", err
	}
	return "", "", finish(m, sshDir, "", recPath)
}

// finish removes the backup (bak, "" for none) and the record of an undone
// --apply, then the directories it created, when empty. The backup goes
// first: a record without its backup is refused, never applied.
func finish(m manifest, sshDir, bak, recPath string) error {
	for _, p := range []string{bak, recPath} {
		if p == "" {
			continue
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if m.CreatedBackupDir {
		_ = os.Remove(filepath.Join(sshDir, backupDir)) // only when empty
	}
	if m.CreatedDir {
		_ = os.Remove(sshDir) // only when empty
	}
	return nil
}

// discard removes what a failed write of target left beside it: the
// backup and the record, which write names only once this run created
// them, and the directories it created, when empty.
func discard(m manifest, target, recPath string) error {
	sshDir := filepath.Dir(target)
	bdir := filepath.Join(sshDir, backupDir)
	var first error
	for _, p := range []string{recPath, m.Backup} {
		if p == "" {
			continue
		}
		if p == m.Backup {
			p = filepath.Join(bdir, m.Backup)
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
// target, report capable, give every named host with settings of its own
// the order it had before, and give every named host that used the
// default a hybrid exchange first. Hosts are checked in sorted order.
func (fx Fixer) confirm(ctx context.Context, p FixPlan) (after []finding.Finding, classical []namedClassical, err error) {
	opts := fx.opts()
	seen := map[string]bool{}
	for _, c := range p.Clients {
		if fx.ConfigFile == "" {
			u, err := UserConfig(ctx, c)
			if err != nil {
				return after, nil, fmt.Errorf("%s: %v", c, err)
			}
			if u.How != Observed || !samePath(u.Path, p.Target) {
				return after, nil, fmt.Errorf("%s does not report reading %s after the write", c, p.Target)
			}
		}
		f := auditClient(ctx, c, opts)
		after = append(after, f)
		if f.Status != finding.Capable {
			return after, nil, fmt.Errorf("%s now reports %s (%s)", c, f.Status, firstNonEmpty(f.Evidence, f.Detail))
		}
		var names []string
		for h := range p.hosts[c] {
			names = append(names, h)
		}
		slices.Sort(names)
		for _, h := range names {
			before := p.hosts[c][h]
			r, err := Resolve(ctx, c, h, opts, noCanonicalize...)
			if err != nil {
				return after, nil, fmt.Errorf("%s: cannot read the order of host %s after the write: %v", c, h, err)
			}
			if slices.Equal(before, p.defaults[c]) {
				// The host used the default; changing it is the point, but
				// only when the change reached it.
				if f := Classify(r.Kex); f.Status != finding.Capable {
					return after, nil, fmt.Errorf("%s left host %s without a hybrid exchange first (%s)", c, h, firstNonEmpty(f.Evidence, f.Detail))
				}
				continue
			}
			if !slices.Equal(r.Kex, before) {
				return after, nil, fmt.Errorf("%s changed the order of host %s, which has settings of its own", c, h)
			}
			// The host has its own settings and they stand unchanged;
			// when they leave its first preference classical, the outcome
			// names it once (the first non-capable client wins).
			if !seen[h] {
				if f := Classify(r.Kex); f.Status != finding.Capable {
					seen[h] = true
					first := ""
					if len(r.Kex) > 0 {
						first = r.Kex[0]
					}
					classical = append(classical, namedClassical{host: h, first: first})
				}
			}
		}
	}
	return after, classical, nil
}

// Apply writes each planned change, then asks the clients. A change they
// do not confirm is rolled back. From the first backup to the end of the
// confirm or rollback, SIGINT, SIGTERM and SIGHUP (Windows: Ctrl-C, and a
// console close as SIGTERM) are caught: a write not yet confirmed is
// rolled back, a second signal does not stop the rollback, and no later
// target is written. The result is printed only after the file is final,
// so a failed print cannot leave a write unconfirmed and in place.
func (fx Fixer) Apply(ctx context.Context) int {
	plans, err := fx.Plan(ctx)
	if err != nil {
		fx.say("pqcheck fix --apply: %v\n", err)
		return FixExitNotDone
	}
	if msg := homeMismatch(planTargets(plans)); msg != "" {
		fx.say("pqcheck fix --apply: %v\n", msg)
		return FixExitNotDone
	}
	if msg := looseDirs(planTargets(plans)); msg != "" {
		fx.say("pqcheck fix --apply: %v\n", msg)
		return FixExitNotDone
	}
	code := FixExitOK
	worse := func(c int) {
		if c > code {
			code = c
		}
	}
	var sig chan os.Signal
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
			fx.say("  not written: %v\n", err)
			worse(FixExitNotDone)
			continue
		}
		if sig == nil {
			sig = make(chan os.Signal, 4)
			defer notifyInterrupt(sig)()
		}
		if s := pending(sig); s != nil {
			fx.say("  not written: interrupted (%v); pqcheck stops here\n", s)
			worse(FixExitNotDone)
			break
		}
		m, recPath, written, err := fx.write(p)
		if errors.Is(err, errPartial) {
			fx.leftover(written)
			fx.say("  CHECK %s: %v; backup: %s; the undo record is %s\n", p.Target, err, filepath.Join(filepath.Dir(p.Target), backupDir, m.Backup), recPath)
			worse(FixExitFileOp)
			continue
		}
		if err != nil {
			// write returns an error other than errPartial only while the
			// target is as it was (replaceFile), so the backup and record
			// this run made can go.
			fx.leftover(written)
			fx.say("  not written: %v\n", err)
			if rerr := discard(m, p.Target, recPath); rerr != nil {
				fx.say("  CHECK %s: removing the backup or undo record failed: %v\n", filepath.Dir(p.Target), rerr)
				worse(FixExitFileOp)
			}
			worse(FixExitNotDone)
			continue
		}
		after, classical, got, cerr := fx.confirmOrSignal(ctx, p, sig)
		if got != nil {
			cerr = fmt.Errorf("interrupted (%v) before the clients confirmed the change", got)
		}
		// The file becomes final here, before anything is printed; the
		// note about a temporary file the write left waits for it too.
		var outcome []string
		if written != "" {
			outcome = append(outcome, leftNote(written))
		}
		if cerr != nil {
			outcome = append(outcome, fmt.Sprintf("  rolled back: %v", cerr))
			left, _, rerr := restore(m, p.Target, recPath)
			if left != "" {
				outcome = append(outcome, leftNote(left))
			}
			if leftAlone(rerr) {
				where := "pqcheck had created it, so there is no backup"
				if m.Existed {
					where = "backup: " + filepath.Join(filepath.Dir(p.Target), backupDir, m.Backup)
				}
				if !errors.Is(rerr, errMissing) {
					where += "; the line pqcheck wrote may still be in it"
				}
				outcome = append(outcome, fmt.Sprintf("  CHECK %s; %s; pqcheck left the file alone", why(rerr, p.Target, "while pqcheck was confirming"), where))
				worse(FixExitFileOp)
			} else if rerr != nil {
				outcome = append(outcome, fmt.Sprintf("  CHECK %s: the rollback failed: %v; the undo record is %s", p.Target, rerr, recPath))
				worse(FixExitFileOp)
			} else {
				outcome = append(outcome, fmt.Sprintf("  %s is as it was; to try by hand, put this line where it applies to hosts without their own settings: %s", p.Target, kexLine(p.Hybrids)))
			}
			worse(FixExitNotDone)
		} else {
			if m.Existed {
				outcome = append(outcome, "  written; backup: "+filepath.Join(filepath.Dir(p.Target), backupDir, m.Backup))
			} else {
				outcome = append(outcome, fmt.Sprintf("  written; pqcheck created %s (no backup: there was no file)", p.Target))
			}
			for _, cl := range classical {
				outcome = append(outcome, fmt.Sprintf("  host %s: %s (unchanged; has its own setting)", cl.host, cl.first))
			}
			p.classicalHosts = classical
			outcome = append(outcome, p.namedHostsLine())
			if len(classical) == 0 {
				outcome = append(outcome, "  ssh is now set to offer a hybrid exchange first (capable); "+proveHint)
			} else {
				outcome = append(outcome, "  the default for hosts without their own settings now offers a hybrid exchange first, while "+namedHostCount(len(classical))+" stayed classical (capable); "+proveHint)
			}
			outcome = append(outcome, "  undo with: "+fx.undoHint())
		}
		for i, f := range after {
			prefix := "  after:   "
			if i > 0 {
				prefix = "           "
			}
			fx.say("%s[%s] %s: %s\n", prefix, f.Status, f.Client, firstNonEmpty(f.Evidence, f.Detail))
		}
		for _, l := range outcome {
			fx.say("%s\n", l)
		}
		if got != nil {
			fmt.Fprintln(fx.Out, "  pqcheck stops here: it was interrupted")
			break
		}
	}
	fx.footer()
	return code
}

// undoHint is the command that undoes this --apply: with --ssh the same
// --ssh, so --undo looks in the home that client reports. The path is
// quoted for the shell of this system (shellArg); a path no quoting shows
// safely is named, not printed.
func (fx Fixer) undoHint() string {
	if fx.SSH == "" {
		return "pqcheck fix --undo"
	}
	arg, ok := shellArg(fx.SSH, scanGOOS)
	if !ok {
		arg = "<the path you gave --apply --ssh>"
	}
	return "pqcheck fix --undo --ssh " + arg
}

// shellArg quotes s as one argument a user can paste into the usual shell
// of goos: POSIX sh single quotes; on Windows winArg. ok is false when s
// holds a control or other non-printing character, or, on Windows, when
// winArg does not pass it.
func shellArg(s, goos string) (arg string, ok bool) {
	for _, r := range s {
		if unicode.IsControl(r) || !unicode.IsPrint(r) {
			return "", false
		}
	}
	if goos == "windows" {
		return winArg(s)
	}
	plain := func(r rune) bool {
		return r < 0x80 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_./:+,@=-", r))
	}
	if s != "" && strings.IndexFunc(s, func(r rune) bool { return !plain(r) }) < 0 {
		return s, true
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'", true
}

// winArg quotes s for cmd and PowerShell from an allow-list, since both
// read more characters than a list of bad ones would name (PowerShell takes
// U+201C, U+201D and U+201E for double quotes, a comma for an array, @ for
// splatting). Bare: ASCII letters and digits and _ . / : \ -. In double
// quotes: also the space, + = , @ ( ) and letters and digits outside ASCII
// (unicode.IsLetter, unicode.IsDigit), so a name such as Çağrı passes.
// Anything else is not printed (ok false), and so is a path that ends in
// a backslash, which before the closing quote reads as an escaped quote.
func winArg(s string) (arg string, ok bool) {
	if s == "" || strings.HasSuffix(s, `\`) {
		return "", false
	}
	bare := true
	for _, r := range s {
		switch {
		case r < 0x80 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(`_./:\-`, r)):
		case strings.ContainsRune(" +=,@()", r), r >= 0x80 && (unicode.IsLetter(r) || unicode.IsDigit(r)):
			bare = false
		default:
			return "", false
		}
	}
	if bare {
		return s, true
	}
	return `"` + s + `"`, true
}

// confirmOrSignal runs confirm until it returns or a signal arrives on
// sig. On a signal it cancels confirm, waits for it to end and returns
// the signal. A signal that arrived while confirm was returning counts
// too; one that arrived before (during the write) starts no confirm.
func (fx Fixer) confirmOrSignal(ctx context.Context, p FixPlan, sig <-chan os.Signal) ([]finding.Finding, []namedClassical, os.Signal, error) {
	// A signal that came during the write starts no ssh.
	if s := pending(sig); s != nil {
		return nil, nil, s, nil
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		after     []finding.Finding
		classical []namedClassical
		err       error
	}
	done := make(chan result, 1)
	go func() {
		a, cl, err := fx.confirm(cctx, p)
		done <- result{a, cl, err}
	}()
	select {
	case r := <-done:
		return r.after, r.classical, pending(sig), r.err
	case s := <-sig:
		cancel()
		r := <-done
		return r.after, r.classical, s, r.err
	}
}

// leftover notes a temporary file pqcheck could not remove. The result
// stands: the file it wrote or kept is complete without it.
func (fx Fixer) leftover(path string) {
	if path != "" {
		fx.say("%s\n", leftNote(path))
	}
}

func leftNote(path string) string {
	return fmt.Sprintf("  note: pqcheck could not remove its temporary file %s; delete it by hand", path)
}

// recEntry is one undo record's file name and what readRecord made of it:
// why is "" when pqcheck accepts it.
type recEntry struct {
	name string
	m    manifest
	why  string
}

// precedes reports whether record a provably was written before record
// b. b proves a's place by naming it in prior: a record that existed
// when b was written is named there. A readable record with a sequence
// number also precedes an unreadable one it does not name (the other did
// not exist when it was written). A number alone proves nothing: a
// record naming nobody cannot be ordered by its seq, so anything else
// leaves the order unproven.
func precedes(a, b recEntry) bool {
	if b.why == "" && slices.Contains(b.m.Prior, a.name) &&
		!(a.why == "" && slices.Contains(a.m.Prior, b.name)) &&
		(a.why != "" || a.m.Seq == 0 || a.m.Seq < b.m.Seq) {
		return true
	}
	if a.why == "" && a.m.Seq > 0 && b.why != "" && !slices.Contains(a.m.Prior, b.name) {
		return true
	}
	return false
}

// latestRecord returns the newest undo record for target that pqcheck
// accepts. A record must be a regular file pqcheck could have written:
// version 2, naming target, the backup config.<time>.bak of its own file
// name (no path), the sha256 of the original, and permission bits only.
// With more than one record the newest is the one precedes orders last;
// a record's name is a time a clock that went back cannot be trusted
// with. When the records' order is not provable the error is errRecord
// and suggests no backup to copy: picking one could restore bytes from
// before the wrong --apply.
// A newer record that is not (cut short, empty, from another version) is
// left in place and named in warns. The one before it is looked at only
// when that --apply's backup holds the bytes target has now (it stopped
// before it changed target); when the backup is missing, that --apply
// may have created target or lost the backup, and when the backup
// differs, that --apply may have changed it — in both cases pqcheck
// cannot tell what it wrote, and going back to an older record would
// skip it, so the error is errRecord. A differing backup is named
// (unusedRecord); a missing one suggests no backup to copy. An
// older record applies only through restore, which writes only over the
// bytes it names. When records exist and none is accepted, the error is
// errRecord. Nothing is changed.
func latestRecord(target string) (m manifest, rec string, warns []string, err error) {
	bdir := filepath.Join(filepath.Dir(target), backupDir)
	dirents, err := os.ReadDir(bdir)
	if errors.Is(err, os.ErrNotExist) {
		return manifest{}, "", nil, os.ErrNotExist
	}
	if err != nil {
		return manifest{}, "", nil, fmt.Errorf("cannot list %s, so pqcheck does not know which undo record is the latest: %v", bdir, err)
	}
	var names []string
	for _, e := range dirents {
		if _, ok := recordStamp(e.Name()); ok {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return manifest{}, "", nil, os.ErrNotExist
	}
	sort.Strings(names)
	entries := make([]recEntry, len(names))
	for i, n := range names {
		m, why := readRecord(filepath.Join(bdir, n), target)
		entries[i] = recEntry{name: n, m: m, why: why}
	}
	if len(entries) > 1 {
		unproven := false
		for i := range entries {
			for j := i + 1; j < len(entries); j++ {
				if precedes(entries[i], entries[j]) == precedes(entries[j], entries[i]) {
					unproven = true
				}
			}
		}
		if unproven {
			return manifest{}, "", nil, fmt.Errorf("%w: the undo records in %s do not prove which of them is the newest (a clock that went back, or a record changed, can do this); pqcheck changes nothing and suggests no backup, as picking one could restore bytes from before the wrong --apply; compare them by hand", errRecord, bdir)
		}
		sort.SliceStable(entries, func(i, j int) bool { return precedes(entries[i], entries[j]) })
		for i := range entries {
			for j := i + 1; j < len(entries); j++ {
				if !precedes(entries[i], entries[j]) || precedes(entries[j], entries[i]) {
					return manifest{}, "", nil, fmt.Errorf("%w: the undo records in %s do not order: pqcheck changes nothing; compare them by hand", errRecord, bdir)
				}
			}
		}
	}
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		if e.why == "" {
			return e.m, filepath.Join(bdir, e.name), warns, nil
		}
		rec := filepath.Join(bdir, e.name)
		ts, _ := recordStamp(e.name)
		bak := filepath.Join(bdir, "config."+ts+".bak")
		differs := backupDiffers(bak, target)
		next := ""
		if i > 0 && differs == "" {
			next = " and looks at the one before it"
		}
		warns = append(warns, fmt.Sprintf("  warning: undo record %s cannot be used: it %s; pqcheck leaves it in place%s", rec, e.why, next))
		if differs == "does not exist" {
			msg := fmt.Sprintf("%s does not exist (that --apply may have created %s, or its backup is gone), so pqcheck cannot tell what that --apply wrote; pqcheck changes nothing and suggests no backup to copy", bak, target)
			if i > 0 {
				msg += fmt.Sprintf(". The older undo record %s is not used: going back to it would skip the --apply of %s", filepath.Join(bdir, entries[i-1].name), rec)
			}
			return manifest{}, "", warns, fmt.Errorf("%w: %s", errRecord, msg)
		}
		if differs != "" {
			msg := fmt.Sprintf("%s, the backup that --apply made, %s, so that --apply may have changed the file and pqcheck cannot tell what it wrote; pqcheck changes nothing. ", bak, differs)
			if st := backupState(bak); st == "" {
				msg += fmt.Sprintf("%s is the file as it was before that --apply: to restore it by hand, copy %s over %s", bak, bak, target)
			} else {
				msg += fmt.Sprintf("%s %s, so it cannot be copied back", bak, st)
			}
			if i > 0 {
				msg += fmt.Sprintf(". The older undo record %s is not used: going back to it would skip the --apply of %s", filepath.Join(bdir, entries[i-1].name), rec)
			}
			return manifest{}, "", warns, fmt.Errorf("%w: %s", errRecord, msg)
		}
	}
	newest := entries[len(entries)-1]
	ts, _ := recordStamp(newest.name)
	hint := "pqcheck leaves " + target + " as it is"
	bak := filepath.Join(bdir, "config."+ts+".bak")
	switch st := backupState(bak); st {
	case "":
		hint += "; " + bak + " is the file as it was before the --apply of " + filepath.Join(bdir, newest.name) + ": to restore it by hand, copy it over " + target
	case "does not exist":
	default:
		hint += "; the backup " + bak + " " + st + ", so it cannot be copied back"
	}
	return manifest{}, "", warns, fmt.Errorf("%w: no undo record pqcheck can use; %s", errRecord, hint)
}

// backupState returns "" when bak is a regular file pqcheck can open for
// reading, the only kind it tells the user to copy back; otherwise its
// condition, a phrase that follows its name.
func backupState(bak string) string {
	fi, err := os.Lstat(bak)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "does not exist"
	case err != nil:
		return "cannot be examined (" + err.Error() + ")"
	case !fi.Mode().IsRegular():
		return "is not a regular file"
	}
	f, err := os.Open(bak)
	if err != nil {
		return "cannot be read (" + err.Error() + ")"
	}
	f.Close()
	return ""
}

// backupDiffers compares bak, the backup of an --apply whose undo record
// cannot be used, with target. It returns "" when bak holds the bytes
// target has now, "does not exist" when there is no bak, and otherwise
// how the two differ, a phrase that follows the backup's name. A bak or
// target pqcheck cannot read differs. "does not exist" is a stop, not a
// pass: that --apply may have created target (Existed: false) or lost its
// backup, and pqcheck cannot tell what it wrote.
func backupDiffers(bak, target string) string {
	fi, err := os.Lstat(bak)
	if errors.Is(err, os.ErrNotExist) {
		return "does not exist"
	}
	if err != nil || !fi.Mode().IsRegular() {
		return "is not a regular file pqcheck can compare with " + target
	}
	old, err := os.ReadFile(bak)
	if err != nil {
		return "cannot be read (" + err.Error() + ")"
	}
	tfi, err := os.Lstat(target)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "is there, but " + target + " does not exist"
	case err != nil || !tfi.Mode().IsRegular():
		return "is there, but " + target + " is not a regular file pqcheck can compare with it"
	}
	cur, err := os.ReadFile(target)
	if err != nil {
		return "is there, but " + target + " cannot be read (" + err.Error() + ")"
	}
	if bytes.Equal(old, cur) {
		return ""
	}
	return "differs from " + target
}

// readRecord reads one undo record for target. why says what is wrong
// with it, "" when pqcheck accepts it.
func readRecord(rec, target string) (m manifest, why string) {
	if fi, err := os.Lstat(rec); err != nil || !fi.Mode().IsRegular() || !ownedByMe(fi) {
		return m, "is not a regular file owned by the current user"
	}
	data, err := os.ReadFile(rec)
	if err != nil {
		return m, "cannot be read: " + err.Error()
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return m, "is not one pqcheck wrote: " + err.Error()
	}
	if m.Version != manifestVersion {
		return m, fmt.Sprintf("has version %d; this pqcheck reads version %d only", m.Version, manifestVersion)
	}
	if !samePath(m.Target, target) {
		return m, "names " + m.Target
	}
	ts, _ := recordStamp(filepath.Base(rec))
	switch {
	case m.Existed && m.Backup != "config."+ts+".bak":
		return m, fmt.Sprintf("names the backup %q, not config.%s.bak", m.Backup, ts)
	case m.Existed && !isSHA256(m.Original):
		return m, "has no sha256 of the original"
	case !m.Existed && (m.Backup != "" || m.Original != ""):
		return m, "names a backup for a file pqcheck created"
	case m.Mode == 0:
		return m, "has mode 0; pqcheck never writes one"
	case m.Mode&^0o777 != 0:
		return m, fmt.Sprintf("has mode %#o, which is more than permission bits", m.Mode)
	case m.Existed && m.Mode&0o400 == 0:
		return m, fmt.Sprintf("has mode %#o, without the owner's read bit; pqcheck never writes one", m.Mode)
	case !isSHA256(m.Written):
		return m, "has no sha256 of what pqcheck wrote"
	case len(m.Prior) > 0 && m.Seq == 0:
		return m, "names records in prior but has no seq"
	}
	seen := map[string]bool{}
	for _, p := range m.Prior {
		if _, ok := recordStamp(p); !ok {
			return m, fmt.Sprintf("names %q in prior, not an undo record's name", p)
		}
		switch {
		case p == filepath.Base(rec):
			return m, "names itself in prior"
		case seen[p]:
			return m, fmt.Sprintf("names %q twice in prior", p)
		}
		seen[p] = true
	}
	return m, ""
}

// recordStamp returns the time in an undo record's name, which must be
// exactly config.<time>.json.
func recordStamp(name string) (string, bool) {
	s, ok1 := strings.CutPrefix(name, "config.")
	s, ok2 := strings.CutSuffix(s, ".json")
	return s, ok1 && ok2 && isStamp(s)
}

// isStamp reports whether s is a time in stampLayout, written as pqcheck
// writes it.
func isStamp(s string) bool {
	t, err := time.Parse(stampLayout, s)
	return err == nil && t.Format(stampLayout) == s
}

func isSHA256(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && strings.ToLower(s) == s
}

// undoTargets lists the user configs --undo looks at without letting ssh
// read any of them: a config ssh refuses is exactly when --undo is needed.
// They are <home>/.ssh/config for the home each client reports with
// ssh -F none -G (which reads no config), or for the account database's
// home when no client reports one; notes name each client that reported
// none. With --ssh, the home that
// client reports, and an error when it reports none: pqcheck does not
// guess which file that client reads. With ConfigFile, that file only.
func (fx Fixer) undoTargets(ctx context.Context) (paths, notes []string, err error) {
	if fx.ConfigFile != "" {
		return []string{fx.ConfigFile}, nil, nil
	}
	clients := fx.Clients
	if clients == nil {
		clients = Clients()
	}
	acct, aerr := lookupAccountHome()
	if fx.SSH != "" {
		if !slices.ContainsFunc(clients, func(c string) bool { return samePath(c, fx.SSH) }) && !isExecutable(fx.SSH) {
			return nil, nil, fmt.Errorf("%s is not an executable file", fx.SSH)
		}
		h, err := clientHome(ctx, fx.SSH)
		if err != nil {
			return nil, nil, fmt.Errorf("%s does not report its home directory (%v), so pqcheck cannot tell which file it reads and restores nothing; "+
				"pqcheck fix --undo without --ssh looks in the home each client reports, and in your account's home only when no client reports one", fx.SSH, err)
		}
		return []string{filepath.Join(h, ".ssh", "config")}, nil, nil
	}
	var homes []string
	for _, c := range clients {
		h, err := clientHome(ctx, c)
		if err != nil {
			notes = append(notes, fmt.Sprintf("note: %s does not report its home directory (%v); --undo did not look at a home only it uses", c, err))
			continue
		}
		homes = append(homes, h)
	}
	// The account database's home only when no client reported one: --apply
	// writes where the clients say, so a home only the account database
	// gives (on Windows it may differ from the client's) would make --undo
	// refuse what --apply let through (homeMismatch).
	if len(homes) == 0 && aerr == nil {
		homes = append(homes, acct)
	}
	for _, h := range homes {
		p := filepath.Join(h, ".ssh", "config")
		if !slices.ContainsFunc(paths, func(o string) bool { return samePath(o, p) }) {
			paths = append(paths, p)
		}
	}
	if len(paths) == 0 {
		return nil, notes, fmt.Errorf("cannot tell the home directory: %v", aerr)
	}
	return paths, notes, nil
}

// undoChecks applies the directory rules before any undo record is read:
// .ssh per checkSSHDir, the home resolvable
// and not a Windows system directory (systemHome), and the backup
// directory per checkBackupDir. found is false when .ssh or the backup
// directory does not exist: there is nothing to undo there.
func undoChecks(path string) (found bool, err error) {
	sshDir := filepath.Dir(path)
	bdir := filepath.Join(sshDir, backupDir)
	if _, err := os.Lstat(sshDir); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err := checkSSHDir(sshDir); err != nil {
		return true, err
	}
	if _, err := os.Lstat(bdir); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	home := filepath.Dir(sshDir)
	rhome, err := filepath.EvalSymlinks(home)
	if err != nil {
		return true, fmt.Errorf("%w: home %s: %v", errUnsafe, home, err)
	}
	if err := systemHome(home, rhome); err != nil {
		return true, err
	}
	return true, checkBackupDir(bdir)
}

// Undo restores the latest backup of each user config, its content byte
// for byte and its permission bits, or removes the file --apply created.
// It writes nothing over a file that changed since --apply wrote it, and
// nothing from a record or backup it does not accept.
func (fx Fixer) Undo(ctx context.Context) int {
	paths, notes, err := fx.undoTargets(ctx)
	printNotes := func() {
		for _, n := range notes {
			fx.say("%s\n", n)
		}
	}
	if err != nil {
		printNotes()
		fx.say("pqcheck fix --undo: %v\n", err)
		return FixExitNotDone
	}
	// A refusal prints the refusal alone: the notes are about homes
	// --undo would look at, and it looks at none.
	if msg := homeMismatch(paths); msg != "" {
		fx.say("pqcheck fix --undo: %v\n", msg)
		return FixExitNotDone
	}
	if msg := looseDirs(paths); msg != "" {
		fx.say("pqcheck fix --undo: %v\n", msg)
		return FixExitNotDone
	}
	printNotes()
	code, found := FixExitOK, false
	worse := func(c int) {
		if c > code {
			code = c
		}
	}
	for _, path := range paths {
		there, err := undoChecks(path)
		if !there {
			continue
		}
		bdir := filepath.Join(filepath.Dir(path), backupDir)
		if err != nil {
			found = true
			fx.say("ssh user config: %s\n  not restored: %v; no undo record was read\n", path, err)
			worse(FixExitNotDone)
			continue
		}
		m, rec, warns, err := latestRecord(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		found = true
		fx.say("ssh user config: %s\n", path)
		for _, w := range warns {
			fx.say("%s\n", w)
		}
		if err != nil {
			fx.say("  not restored: %v\n", err)
			worse(FixExitNotDone)
			continue
		}
		if fi, err := os.Lstat(path); err == nil && (!fi.Mode().IsRegular() || !ownedByMe(fi)) {
			fx.say("  not restored: %s is not a regular file or not yours, so pqcheck leaves it alone; the undo record is %s\n", path, rec)
			worse(FixExitNotDone)
			continue
		}
		left, done, err := restore(m, path, rec)
		fx.leftover(left)
		bak := filepath.Join(bdir, m.Backup)
		switch {
		case errors.Is(err, errMissing):
			how := fmt.Sprintf("to have the file as it was before --apply, copy %s to %s by hand", bak, path)
			if !m.Existed {
				how = "pqcheck had created it, so there is no backup to copy back"
			} else if st := backupState(bak); st != "" {
				how = fmt.Sprintf("the backup %s %s, so it cannot be copied back", bak, st)
			}
			fx.say("  not restored: %s is missing; pqcheck creates nothing; %s; the undo record is %s\n", path, how, rec)
			worse(FixExitNotDone)
			continue
		case leftAlone(err):
			where := "pqcheck had created it, so there is no backup; to undo by hand, remove the line pqcheck wrote"
			if st := backupState(bak); m.Existed && st == "" {
				where = "the backup is " + bak + "; to restore it by hand, copy the backup over it"
			} else if m.Existed {
				where = "the backup " + bak + " " + st + ", so it cannot be copied back"
			}
			fx.say("  not restored: %s, so pqcheck leaves it alone; %s\n", why(err, path, "after pqcheck wrote it"), where)
			worse(FixExitNotDone)
			continue
		case errors.Is(err, errRecord), errors.Is(err, errUnsafe), errors.Is(err, errUnread):
			fx.say("  not restored: %v; the undo record is %s\n", err, rec)
			worse(FixExitNotDone)
			continue
		case err != nil:
			// The backup is the file as it was: the one to restore from
			// by hand when the write stopped part way.
			also := ""
			if m.Existed {
				also = "; the backup is " + bak
			}
			fx.say("  CHECK %s: restoring failed: %v%s; the undo record is %s\n", path, err, also, rec)
			worse(FixExitFileOp)
			continue
		}
		switch {
		case done != "":
			fx.say("  %s\n", done)
		case m.Existed:
			fx.say("  restored from the backup of %s\n", m.Time)
		default:
			fx.say("  removed: pqcheck had created it on %s\n", m.Time)
		}
	}
	if !found {
		var dirs []string
		for _, p := range paths {
			dirs = append(dirs, filepath.Join(filepath.Dir(p), backupDir))
		}
		fx.say("pqcheck fix --undo: no pqcheck backup found (looked in %s)\n", strings.Join(dirs, ", "))
		return FixExitNotDone
	}
	return code
}

// fileThere reports whether p is a regular file (not followed if a link).
func fileThere(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode().IsRegular()
}
