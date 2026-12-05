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

// V3 of round V: SHA256SUMS is exactly the lines release-files.sh names,
// each ending in a newline, the last one too, and nothing more. The
// install job counts them with wc -l, which misses a last line without
// one.
func TestReleaseCheckSumsLines(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the release scripts run on Linux and macOS")
	}
	script := repoFile(t, filepath.Join("scripts", "release-check.sh"))
	root := repoFile(t, ".")
	for _, c := range []struct {
		name string
		ok   bool
		edit func(string) string
	}{
		{"as written", true, func(s string) string { return s }},
		{"no newline at the end", false, func(s string) string { return strings.TrimSuffix(s, "\n") }},
		{"empty line at the end", false, func(s string) string { return s + "\n" }},
		{"empty line in the middle", false, func(s string) string { return strings.Replace(s, "\n", "\n\n", 1) }},
		{"empty line first", false, func(s string) string { return "\n" + s }},
		{"a line more", false, func(s string) string { return s + strings.SplitAfter(s, "\n")[0] }},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := fakeDist(t)
			p := filepath.Join(dir, "SHA256SUMS")
			editFile(t, p, c.edit)
			cmd := exec.Command("sh", script, dir, root)
			cmd.Env = baseEnv(t, t.TempDir())
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			if (err == nil) != c.ok {
				b, _ := os.ReadFile(p)
				t.Fatalf("passed %v, want %v\nSHA256SUMS %q\nstdout %q\nstderr %q", err == nil, c.ok, b, stdout.String(), stderr.String())
			}
			if !c.ok && stdout.Len() > 0 {
				t.Errorf("a refusal printed on stdout: %q", stdout.String())
			}
		})
	}
}
