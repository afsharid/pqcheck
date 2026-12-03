package sshcheck

import (
	"path"
	"strings"
)

// systemRoots returns the Windows system directories a client's home must
// not be in or under: the Windows directory, ProgramData and the Program
// Files directories, from the environment and the registry. It is nil on
// other systems. Tests replace it.
var systemRoots = defaultSystemRoots

// inSystemTree reports whether p is one of roots or under one. Both are
// compared as Windows paths on every system (winNorm). Empty and relative
// roots count for nothing.
func inSystemTree(p string, roots []string) bool {
	p, _ = winNorm(p)
	for _, r := range roots {
		r, _ = winNorm(r)
		if !strings.HasPrefix(r, "/") && !(len(r) >= 3 && r[1] == ':' && r[2] == '/') {
			continue
		}
		if p == r || strings.HasPrefix(p, strings.TrimSuffix(r, "/")+"/") {
			return true
		}
	}
	return false
}

// winNorm returns p as a lower-case Windows path with forward slashes:
// the \\?\, \\.\ and \??\ prefixes removed (\\?\UNC\ and \\.\UNC\ become
// \\), the trailing dots and spaces Win32 strips from each element
// removed, and . and .. resolved. known is true for the two forms pqcheck
// can place, a drive path (C:\x) and a UNC path (\\server\share\x); a
// drive-relative path (C:x), a path rooted without a drive (\x), a device
// or volume name (\\.\pipe\x, \\?\Volume{…}\x, \\?\GLOBALROOT\x) and a
// relative path are not known.
func winNorm(p string) (norm string, known bool) {
	if p == "" {
		return "", false
	}
	s := strings.ReplaceAll(p, `\`, "/")
	low := strings.ToLower(s)
	prefixed := false
	for _, pre := range []string{"//?/unc/", "//./unc/", "/??/unc/"} {
		if strings.HasPrefix(low, pre) {
			s, low, prefixed = "//"+s[len(pre):], "//"+low[len(pre):], true
			break
		}
	}
	if !prefixed {
		for _, pre := range []string{"//?/", "//./", "/??/"} {
			if strings.HasPrefix(low, pre) {
				s, low = s[len(pre):], low[len(pre):]
				if !winDrivePath(low) {
					return clean("/", low), false // a device or volume name
				}
				break
			}
		}
	}
	switch {
	case winDrivePath(low):
		return clean(low[:2]+"/", low[3:]), true
	case len(low) >= 2 && low[1] == ':':
		return clean(low[:2], low[2:]), false
	case strings.HasPrefix(low, "//"):
		parts := strings.SplitN(low[2:], "/", 3)
		if len(parts) < 2 || parts[0] == "" || parts[1] == "" || parts[0] == "." || parts[0] == "?" {
			return clean("/", low), false
		}
		rest := ""
		if len(parts) == 3 {
			rest = parts[2]
		}
		return strings.TrimSuffix(clean("//"+parts[0]+"/"+parts[1]+"/", rest), "/"), true
	case strings.HasPrefix(low, "/"):
		return clean("/", low), false
	}
	return clean("", low), false
}

func winDrivePath(s string) bool {
	return len(s) >= 3 && s[1] == ':' && s[2] == '/' && s[0] >= 'a' && s[0] <= 'z'
}

// clean joins root and the elements of rest with the trailing dots and
// spaces of each element removed, resolving . and .. without going above
// root.
func clean(root, rest string) string {
	var out []string
	for _, e := range strings.Split(rest, "/") {
		if e != "." && e != ".." {
			e = strings.TrimRight(e, ". ")
		}
		if e != "" {
			out = append(out, e)
		}
	}
	return root + strings.TrimPrefix(path.Clean("/"+strings.Join(out, "/")), "/")
}

// fillSystemDrive replaces an unexpanded %SystemDrive% in a registry value
// with the drive of systemRoot (C:\Windows gives C:). Without a drive in
// systemRoot, s stays as it is and, being relative, counts for nothing.
func fillSystemDrive(s, systemRoot string) string {
	const name = "%systemdrive%"
	i := strings.Index(strings.ToLower(s), name)
	if i < 0 || len(systemRoot) < 2 || systemRoot[1] != ':' {
		return s
	}
	return s[:i] + systemRoot[:2] + s[i+len(name):]
}
