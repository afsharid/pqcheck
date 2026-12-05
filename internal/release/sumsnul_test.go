package release

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// X5 of round X: $(tail -c 1 …) drops a NUL, so a SHA256SUMS whose last
// byte is a NUL read as one that ends in a newline, and a tail that
// failed read the same way. The last byte must be 0a, the file must hold
// no NUL, and the refusal must say which.
func TestReleaseCheckSumsNUL(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the release scripts run on Linux and macOS")
	}
	script := repoFile(t, filepath.Join("scripts", "release-check.sh"))
	root := repoFile(t, ".")
	failing := func(t *testing.T, name string) []string {
		bin := t.TempDir()
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")}
	}
	for _, c := range []struct {
		name string
		edit func(string) string
		env  func(*testing.T) []string
		want string // in stderr
	}{
		{"NUL after the last newline", func(s string) string { return s + "\x00" }, nil, "last byte"},
		{"NUL in place of the last newline", func(s string) string { return strings.TrimSuffix(s, "\n") + "\x00" }, nil, "last byte"},
		{"NUL in the middle", func(s string) string { return strings.Replace(s, "\n", "\x00\n", 1) }, nil, "NUL"},
		{"tail fails", func(s string) string { return s }, func(t *testing.T) []string { return failing(t, "tail") }, "last byte"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := fakeDist(t)
			p := filepath.Join(dir, "SHA256SUMS")
			editFile(t, p, c.edit)
			var extra []string
			if c.env != nil {
				extra = c.env(t)
			}
			cmd := exec.Command("sh", script, dir, root)
			cmd.Env = baseEnv(t, t.TempDir(), extra...)
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			if err == nil || !strings.Contains(stderr.String(), c.want) {
				b, _ := os.ReadFile(p)
				t.Fatalf("err %v, want a refusal that says %q\nSHA256SUMS %q\nstdout %q\nstderr %q", err, c.want, b, stdout.String(), stderr.String())
			}
			if stdout.Len() > 0 {
				t.Errorf("a refusal printed on stdout: %q", stdout.String())
			}
		})
	}
}
