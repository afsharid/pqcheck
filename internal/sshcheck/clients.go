package sshcheck

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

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
	if root := os.Getenv("SystemRoot"); root != "" {
		out = append(out, filepath.Join(root, "System32", "OpenSSH", "ssh.exe"))
	}
	if pf := os.Getenv("ProgramFiles"); pf != "" {
		out = append(out, filepath.Join(pf, "OpenSSH", "ssh.exe"))
	}
	// Git for Windows ships its own ssh under <git root>\usr\bin. git.exe
	// sits in <root>\cmd, <root>\bin or <root>\mingw64\bin.
	if git, err := exec.LookPath("git"); err == nil {
		d := filepath.Dir(git)
		for i := 0; i < 3; i++ {
			out = append(out, filepath.Join(d, "usr", "bin", "ssh.exe"))
			d = filepath.Dir(d)
		}
	}
	return out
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
		// current directory; os/exec refuses those too.
		if dir == "" || !filepath.IsAbs(dir) {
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

func isExecutable(path string) bool {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	return runtime.GOOS == "windows" || fi.Mode().Perm()&0o111 != 0
}
