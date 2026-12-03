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
// compared as Windows paths on every system: either separator, any case,
// without a \\?\ prefix. Empty and relative roots count for nothing.
func inSystemTree(p string, roots []string) bool {
	p = winNorm(p)
	for _, r := range roots {
		r = winNorm(r)
		if !strings.HasPrefix(r, "/") && !(len(r) >= 2 && r[1] == ':') {
			continue
		}
		if p == r || strings.HasPrefix(p, strings.TrimSuffix(r, "/")+"/") {
			return true
		}
	}
	return false
}

func winNorm(s string) string {
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, `\`, "/")
	s = strings.TrimPrefix(s, "//?/")
	return strings.ToLower(path.Clean(s))
}
