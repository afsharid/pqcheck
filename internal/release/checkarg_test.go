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

// V1 of round V: a third argument to release-check.sh, when given, is the
// digest the build published and must be 64 lowercase hex digits. Any
// other value, the empty one included, is refused before the script looks
// at anything: no "sums=" on stdout and no "checked" on stderr. Given, the
// comparison always runs. The two-argument form of the build job stays.
func TestReleaseCheckDigestArgument(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the release scripts run on Linux and macOS")
	}
	script := repoFile(t, filepath.Join("scripts", "release-check.sh"))
	root := repoFile(t, ".")
	dir := fakeDist(t)
	sums, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	good := digest(sums)
	run := func(t *testing.T, dist string, args ...string) (string, string, error) {
		cmd := exec.Command("sh", append([]string{script, dist, root}, args...)...)
		cmd.Env = baseEnv(t, t.TempDir())
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		return stdout.String(), stderr.String(), err
	}
	for _, c := range []struct{ name, arg string }{
		{"empty", ""},
		{"x", "x"},
		{"63 digits", good[:63]},
		{"65 digits", good + "0"},
		{"uppercase", strings.ToUpper(good)},
		{"trailing space", good + " "},
		{"leading space", " " + good},
		{"trailing newline", good + "\n"},
		{"not hex", strings.Repeat("g", 64)},
	} {
		t.Run(c.name, func(t *testing.T) {
			// The real dist, and one that does not exist: the argument is
			// refused before the script looks at the directory.
			for _, d := range []string{dir, filepath.Join(t.TempDir(), "none")} {
				out, errOut, err := run(t, d, c.arg)
				if err == nil || strings.Contains(out, "sums=") || strings.Contains(errOut, "checked") {
					t.Errorf("%q, dist %s: err %v\nstdout %q\nstderr %q\nwant a refusal", c.arg, d, err, out, errOut)
				}
				if !strings.Contains(errOut, "64 lowercase hex digits") {
					t.Errorf("%q, dist %s: stderr %q does not say why", c.arg, d, errOut)
				}
			}
		})
	}
	// Given and right: checked. Given and other: refused. Not given: checked.
	if out, errOut, err := run(t, dir, good); err != nil || out != "sums="+good+"\n" {
		t.Errorf("the right digest: %v %q %q", err, out, errOut)
	}
	if out, _, err := run(t, dir, strings.Repeat("0", 64)); err == nil || out != "" {
		t.Errorf("another digest: %v %q", err, out)
	}
	if out, errOut, err := run(t, dir); err != nil || out != "sums="+good+"\n" {
		t.Errorf("two arguments: %v %q %q", err, out, errOut)
	}
}

// The sign job calls release-check.sh with three arguments, the third the
// digest the build job published, and nowhere with two.
func TestReleaseSignCheckHasThreeArguments(t *testing.T) {
	sign := job(t, workflowFile(t, "release.yml"), "sign")
	if n := strings.Count(sign, "release-check.sh"); n != 1 {
		t.Fatalf("the sign job runs release-check.sh %d times, want 1", n)
	}
	check := step(t, sign, "check the build's digests")
	for _, w := range []string{
		"          SUMS_SHA256: ${{ needs.build.outputs.sums }}\n",
		"          sh scripts/release-check.sh out/dist . \"$SUMS_SHA256\"\n",
	} {
		if !strings.Contains(check, w) {
			t.Errorf("the sign job's check lacks %q:\n%s", w, check)
		}
	}
	if n := strings.Count(check, "SUMS_SHA256"); n != 2 {
		t.Errorf("SUMS_SHA256 named %d times in the check, want 2 (set, passed):\n%s", n, check)
	}
}
