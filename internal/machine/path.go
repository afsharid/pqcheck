package machine

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Executables returns the executables named name (name.exe on Windows) in
// the absolute PATH entries of s, in PATH order, each file once (compared
// through symlinks), at most max. Relative PATH entries are skipped.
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

// IsAbs reports whether a PATH entry is absolute on s. On Windows that is
// a drive path (C:\ or C:/) or a UNC path; tests, which set Root, may also
// use a leading slash.
func IsAbs(s System, dir string) bool {
	if s.GOOS != "windows" {
		return strings.HasPrefix(dir, "/")
	}
	if len(dir) >= 3 && dir[1] == ':' && (dir[2] == '\\' || dir[2] == '/') {
		c := dir[0] | 0x20
		return c >= 'a' && c <= 'z'
	}
	if strings.HasPrefix(dir, `\\`) {
		return true
	}
	return s.Root != "" && strings.HasPrefix(dir, "/")
}
