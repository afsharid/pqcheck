package sshcheck

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/afsharid/pqcheck/internal/regfile"
)

// `ssh -v` logs each configuration file it opens, after fopen succeeded and
// before the first line is parsed (readconf.c read_config_file_depth:
// `debug("Reading configuration data %.200s", filename)`). A file that does
// not exist or cannot be opened is not logged. Before reading any file it
// logs its release, which starts with "OpenSSH_" on every client pqcheck
// has seen (docs/FACTS.md). OpenSSH 10.0 and later log it with debug(), so
// the line reads "debug1: OpenSSH_..."; 8.9 to 9.9 log it with logit()
// when -v is given, and the line is plain "OpenSSH_...".
const (
	readPrefix    = "debug1: Reading configuration data "
	debugPrefix   = "debug1: "
	releasePrefix = "OpenSSH_"
	// debugPathMax is the "%.200s" above: a longer path is cut.
	debugPathMax = 200
)

// isReleaseLine reports whether line is ssh's release line in either form.
func isReleaseLine(line string) bool {
	return strings.HasPrefix(strings.TrimPrefix(line, debugPrefix), releasePrefix)
}

// errCoverage reports that the files ssh read and the files pqcheck
// scanned could not be shown to agree.
var errCoverage = errors.New("pqcheck could not confirm that it checked every ssh config file this client reads")

// readReport is what one `ssh -v -G` run says about its configuration files.
type readReport struct {
	// files are the paths in the order ssh logged them, each once.
	files []string
	// understood is true when the release line was seen before any
	// "Reading configuration data" line, so the log is in the expected
	// form. A run that reads no file at all is understood with no files;
	// one whose log pqcheck cannot read is not understood.
	understood bool
}

func parseReadReport(stderr string) readReport {
	var r readReport
	readSeen := false
	for _, line := range strings.Split(stderr, "\n") {
		// ssh ends each line it logs on stderr with "\r\n" on every
		// system (log.c do_log; docs/FACTS.md "A CR at the end of a config
		// file name"). Outside Windows a file name may end in a CR, which
		// comes before that one and stays; a Windows file name holds none.
		if scanGOOS == "windows" {
			line = strings.TrimRight(line, "\r")
		} else {
			line = strings.TrimSuffix(line, "\r")
		}
		if isReleaseLine(line) && !readSeen {
			r.understood = true
		}
		if p, ok := strings.CutPrefix(line, readPrefix); ok && p != "" {
			readSeen = true
			dup := false
			for _, f := range r.files {
				dup = dup || f == p
			}
			if !dup {
				r.files = append(r.files, p)
			}
		}
	}
	return r
}

// cover checks one run's report against the scan. Every file ssh reports
// reading must be one pqcheck scanned (the same file, compared with
// os.SameFile, so symlinks, case and separators do not matter); a file it
// did not scan is scanned now, without following its Include lines, whose
// files ssh reports on their own, and counted in added. user, the file
// pqcheck takes for the user configuration, must be among the reported
// files when it exists.
func (sc *scanner) cover(rep readReport, user string) (added int, err error) {
	if !rep.understood {
		return 0, fmt.Errorf("%w: `ssh -v -G` printed no %q line before the config files it read, so pqcheck cannot tell which config files it read", errCoverage, releasePrefix+"...")
	}
	var read []os.FileInfo
	for _, p := range rep.files {
		if len(p) >= debugPathMax {
			return added, fmt.Errorf("%w: ssh reports reading a config file whose path it cut to %d bytes: %s", errCoverage, debugPathMax, p)
		}
		local, ok := sc.localPath(p)
		if !ok {
			return added, fmt.Errorf("%w: ssh reports reading %s, which pqcheck cannot map to a file", errCoverage, p)
		}
		// fi is kept in read and compared after the loop, so it comes from
		// a handle and names the file of now (see pinFile).
		fi, err := statOpen(local)
		if err != nil {
			return added, fmt.Errorf("%w: ssh reports reading %s, which pqcheck cannot open: %v", errCoverage, p, err)
		}
		read = append(read, fi)
		if sc.wasScanned(fi) {
			continue
		}
		if err := sc.file(local, "", -1); err != nil {
			return added, err
		}
		added++
	}
	if user != "" {
		if fi, err := os.Stat(user); err == nil && !sameAny(read, fi) {
			return added, fmt.Errorf("%w: %s exists and pqcheck takes it for your user config, but ssh does not report reading it", errCoverage, user)
		}
	}
	return added, nil
}

func (sc *scanner) wasScanned(fi os.FileInfo) bool {
	for _, s := range sc.scanned {
		if os.SameFile(s.info, fi) {
			return true
		}
	}
	return false
}

// unchanged reports an error when a scanned file is no longer the same
// file or no longer has the content the scan read: ssh may then have read
// something the scan did not.
func (sc *scanner) unchanged() error {
	for _, s := range sc.scanned {
		f, fi, err := openConfig(s.path)
		if err != nil {
			return fmt.Errorf("%w: %s was replaced while pqcheck read it", errCoverage, s.path)
		}
		if !os.SameFile(fi, s.info) {
			f.Close()
			return fmt.Errorf("%w: %s was replaced while pqcheck read it", errCoverage, s.path)
		}
		data, rerr := io.ReadAll(io.LimitReader(f, maxConfigSize+1))
		f.Close()
		if rerr != nil || len(data) > maxConfigSize || sha256.Sum256(data) != s.sum {
			return fmt.Errorf("%w: %s changed while pqcheck read it", errCoverage, s.path)
		}
	}
	return nil
}

// statOpen returns the FileInfo of the regular file path names, through
// symlinks, from a read-only handle: unlike os.Stat on Windows, it carries
// the file's identity from the moment it was taken.
func statOpen(path string) (os.FileInfo, error) {
	f, fi, err := openConfig(path)
	if err != nil {
		return nil, err
	}
	f.Close()
	return fi, nil
}

// openConfig opens an ssh config file for reading: a regular file, or, on
// unix, the null device, which reads as an empty file (`ssh -F /dev/null`,
// or a system config linked to it; docs/FACTS.md "ssh and /dev/null").
// The device counts as the null device only when os.SameFile shows it is
// os.DevNull, before and after the open; every other non-regular file is
// refused, since reading a FIFO or a terminal can block.
func openConfig(path string) (*os.File, os.FileInfo, error) {
	f, fi, err := regfile.Open(path)
	if err == nil || !errors.Is(err, regfile.ErrNotRegular) || scanGOOS == "windows" {
		return f, fi, err
	}
	null, nerr := os.Stat(os.DevNull)
	pfi, perr := os.Stat(path)
	if nerr != nil || perr != nil || !os.SameFile(pfi, null) {
		return nil, nil, err
	}
	f, oerr := os.Open(path)
	if oerr != nil {
		return nil, nil, oerr
	}
	ffi, serr := f.Stat()
	if serr != nil || !os.SameFile(ffi, null) {
		f.Close()
		return nil, nil, err
	}
	return f, ffi, nil
}

func sameAny(list []os.FileInfo, fi os.FileInfo) bool {
	for _, x := range list {
		if os.SameFile(x, fi) {
			return true
		}
	}
	return false
}

// localPath maps a path as ssh logged it to one this process can open. On
// Windows, Win32-OpenSSH logs its system directory as "__PROGRAMDATA__"
// (config.h.vs SSHDIR), which it replaces with %ProgramData%
// (w32fd.c, misc.c); Git for Windows' MSYS ssh logs POSIX paths: "/c/..."
// for drive C: and "/etc/..." under its MSYS root.
func (sc *scanner) localPath(p string) (string, bool) {
	if scanGOOS != "windows" {
		return p, true
	}
	const pd = "__PROGRAMDATA__"
	switch {
	case len(p) >= len(pd) && strings.EqualFold(p[:len(pd)], pd) &&
		(len(p) == len(pd) || p[len(pd)] == '/' || p[len(pd)] == '\\'):
		root := os.Getenv("ProgramData")
		if !localDir(scanGOOS, root) {
			return "", false
		}
		return root + p[len(pd):], true
	case isDrivePath(p):
		return p, true
	case isMSYSDrive(p):
		if !cleanMSYSDrive(p) {
			return "", false
		}
		return p[1:2] + ":/" + strings.TrimPrefix(p[2:], "/"), true
	case p == "/tmp" || strings.HasPrefix(p, "/tmp/"):
		// Git for Windows mounts the user's %TEMP% at /tmp, not <root>\tmp
		// (CI run 47155147454 logged /tmp/... for a home under %TEMP%).
		// pqcheck does not read the mount table, so it maps no such path.
		return "", false
	case strings.HasPrefix(p, "/"):
		if !cleanMSYSDrive(p) {
			return "", false
		}
		root := msysRoot(sc.sshPath)
		if root == "" {
			return "", false
		}
		return filepath.Join(root, filepath.FromSlash(p)), true
	}
	return "", false
}

// isMSYSDrive reports whether p is MSYS's form of a drive path: "/c" or
// "/c/...".
func isMSYSDrive(p string) bool {
	return len(p) >= 2 && p[0] == '/' && isASCIILetter(p[1]) && (len(p) == 2 || p[2] == '/')
}

// cleanMSYSDrive reports whether the MSYS drive path p has no ".", ".."
// or empty element and no backslash: /c/../x would map to c:/../x, a path
// pqcheck does not take for the one ssh reads (Z3 of round Z).
func cleanMSYSDrive(p string) bool {
	return !strings.Contains(p, `\`) && path.Clean(p) == p
}

func isASCIILetter(c byte) bool {
	c |= 0x20
	return c >= 'a' && c <= 'z'
}

// msysRoot returns <root> for a client at <root>\usr\bin\ssh.exe, else "".
// Under scanGOOS "windows" the client path's separators are normalized so
// the rule runs the same on a POSIX host.
func msysRoot(sshPath string) string {
	if scanGOOS == "windows" {
		sshPath = strings.ReplaceAll(sshPath, `\`, "/")
	}
	bin := filepath.Dir(sshPath)
	usr := filepath.Dir(bin)
	if !strings.EqualFold(filepath.Base(bin), "bin") || !strings.EqualFold(filepath.Base(usr), "usr") {
		return ""
	}
	return filepath.Dir(usr)
}
