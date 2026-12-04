package sshcheck

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/afsharid/pqcheck/internal/machine"
)

// localDir reports whether dir, from PATH or the environment, is a path
// audit may stat on goos (machine.IsAbs): on Windows only a drive path, so
// a UNC or device path never opens a connection.
func localDir(goos, dir string) bool {
	return machine.IsAbs(machine.System{GOOS: goos}, dir)
}

// envDir returns the variable's value when it is a local absolute
// directory (localDir), else "".
func envDir(name string) string {
	if v := os.Getenv(name); localDir(runtime.GOOS, v) {
		return v
	}
	return ""
}

// sshName is the client executable's file name on this system.
func sshName() string {
	if runtime.GOOS == "windows" {
		return "ssh.exe"
	}
	return "ssh"
}

// knownPlaces lists where ssh clients are usually installed outside PATH.
func knownPlaces() []string {
	if runtime.GOOS != "windows" {
		return []string{"/usr/bin/ssh"}
	}
	var out []string
	if root := envDir("SystemRoot"); root != "" {
		out = append(out, filepath.Join(root, "System32", "OpenSSH", "ssh.exe"))
	}
	if pf := envDir("ProgramFiles"); pf != "" {
		out = append(out, filepath.Join(pf, "OpenSSH", "ssh.exe"))
	}
	// Git for Windows ships its own ssh under <git root>\usr\bin. git.exe
	// sits in <root>\cmd, <root>\bin or <root>\mingw64\bin. The first
	// git.exe in a local PATH entry is used; exec.LookPath is not, since it
	// would stat network entries too.
	if git := firstOnPath(os.Getenv("PATH"), "git.exe"); git != "" {
		d := filepath.Dir(git)
		for i := 0; i < 3; i++ {
			out = append(out, filepath.Join(d, "usr", "bin", "ssh.exe"))
			d = filepath.Dir(d)
		}
	}
	return out
}

// firstOnPath returns the first regular file name in a local PATH entry
// (localDir), or "".
func firstOnPath(pathEnv, name string) string {
	for _, dir := range filepath.SplitList(pathEnv) {
		if !localDir(runtime.GOOS, dir) {
			continue
		}
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

// Clients returns every distinct ssh client found: each match on PATH in
// PATH order, then the usual install places. Paths are absolute; two paths
// that resolve to the same file count once.
func Clients() []string {
	return findClients(os.Getenv("PATH"), knownPlaces())
}

func findClients(pathEnv string, extra []string) []string {
	var candidates []string
	for _, dir := range filepath.SplitList(pathEnv) {
		// A relative PATH entry would make the result depend on the
		// current directory; os/exec refuses those too. A network entry
		// on Windows is not stat'ed (localDir).
		if !localDir(runtime.GOOS, dir) {
			continue
		}
		candidates = append(candidates, filepath.Join(dir, sshName()))
	}
	candidates = append(candidates, extra...)

	seen := map[string]bool{}
	var out []string
	for _, c := range candidates {
		if !isExecutable(c) {
			continue
		}
		real, err := filepath.EvalSymlinks(c)
		if err != nil {
			continue
		}
		key := filepath.Clean(real)
		if runtime.GOOS == "windows" {
			key = strings.ToLower(key)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, filepath.Clean(c))
	}
	return out
}

// clientsAbsent reports a positive observation that no ssh client is
// installed where Clients looks (noClient). On Windows the places of
// Windows' own client and of an installed Win32-OpenSSH must be known, so
// SystemRoot and ProgramFiles must be local absolute directories.
func clientsAbsent() bool {
	if runtime.GOOS == "windows" && (envDir("SystemRoot") == "" || envDir("ProgramFiles") == "") {
		return false
	}
	return noClient(os.Getenv("PATH"), knownPlaces())
}

// noClient reports whether PATH is set, every PATH entry is a local
// absolute directory, and no file named ssh is in any entry or at any of
// the extra places: stat'ing each says it does not exist (machine.Missing).
func noClient(pathEnv string, extra []string) bool {
	if pathEnv == "" {
		return false
	}
	for _, dir := range filepath.SplitList(pathEnv) {
		if !localDir(runtime.GOOS, dir) || !machine.Missing(filepath.Join(dir, sshName())) {
			return false
		}
	}
	for _, p := range extra {
		if !machine.Missing(p) {
			return false
		}
	}
	return true
}

func isExecutable(path string) bool {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	return runtime.GOOS == "windows" || fi.Mode().Perm()&0o111 != 0
}
