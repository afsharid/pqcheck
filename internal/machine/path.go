package machine

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// AbsentOnPath reports whether PATH positively shows no file named name
// (name.exe on Windows): PATH is set, every entry is absolute (IsAbs), and
// in each one stat'ing name says it does not exist (Missing). A relative,
// empty or network entry, or a name that is there but could not be stat'ed
// or run, is not that observation.
func AbsentOnPath(s System, name string) bool {
	sep := ":"
	if s.GOOS == "windows" {
		sep, name = ";", name+".exe"
	}
	path := s.Getenv("PATH")
	if path == "" {
		return false
	}
	for _, dir := range strings.Split(path, sep) {
		if !IsAbs(s, dir) || !Missing(s.Path(filepath.Join(dir, name))) {
			return false
		}
	}
	return true
}

// Executables returns the executables named name (name.exe on Windows) in
// the absolute PATH entries of s (IsAbs), in PATH order, each file once
// (compared through symlinks), at most max. Other PATH entries, relative or
// network paths, are skipped without touching the file system.
func Executables(s System, name string, max int) []string {
	sep := ":"
	if s.GOOS == "windows" {
		sep, name = ";", name+".exe"
	}
	var out []string
	seen := map[string]bool{}
	for _, dir := range strings.Split(s.Getenv("PATH"), sep) {
		if !IsAbs(s, dir) {
			continue
		}
		p := filepath.Join(dir, name)
		local := s.Path(p)
		fi, err := os.Stat(local)
		// The execute bits are checked where the file system has them.
		if err != nil || !fi.Mode().IsRegular() || (runtime.GOOS != "windows" && fi.Mode().Perm()&0o111 == 0) {
			continue
		}
		key := local
		if r, err := filepath.EvalSymlinks(local); err == nil {
			key = r
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, p)
		if len(out) == max {
			break
		}
	}
	return out
}

// HomeDir returns s.Home for files audit reads under the home directory.
// An empty or relative home is refused, since a file under it would be
// read from the working directory, and so is a network path on Windows
// (IsNetwork), which audit does not open.
func HomeDir(s System) (string, error) {
	switch {
	case s.Home == "":
		return "", errors.New("the home directory is not known")
	case IsNetwork(s, s.Home):
		return "", fmt.Errorf("the home directory %s is a network path, which audit does not open", s.Home)
	case !IsAbs(s, s.Home):
		return "", fmt.Errorf("the home directory %q is not an absolute path", s.Home)
	}
	return s.Home, nil
}

// IsAbs reports whether a path from PATH or the environment is one audit
// may use on s. On Windows that is only a drive path (C:\ or C:/): a path
// starting with two slashes (\\server\share, //server/share, \\?\, \\.\)
// can name a network share, and stat'ing it would open a connection
// (IsNetwork). Tests, which set Root, may also use one leading slash.
func IsAbs(s System, dir string) bool {
	if s.GOOS != "windows" {
		return strings.HasPrefix(dir, "/")
	}
	if len(dir) >= 3 && dir[1] == ':' && (dir[2] == '\\' || dir[2] == '/') {
		c := dir[0] | 0x20
		return c >= 'a' && c <= 'z'
	}
	return s.Root != "" && strings.HasPrefix(dir, "/") && !IsNetwork(s, dir)
}

// IsNetwork reports whether p starts with two slashes on Windows, the form
// of UNC and device paths. audit refuses such a path before it touches the
// file system. A drive letter mapped to a share is not seen here
// (docs/FACTS.md, "Windows paths from PATH and the environment").
func IsNetwork(s System, p string) bool {
	if s.GOOS != "windows" || len(p) < 2 {
		return false
	}
	isSlash := func(c byte) bool { return c == '\\' || c == '/' }
	return isSlash(p[0]) && isSlash(p[1])
}
