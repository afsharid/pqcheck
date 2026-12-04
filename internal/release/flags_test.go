package release

import (
	"os/exec"
	"path/filepath"
	"runtime"

	"testing"
)

// Item 6 of round 3: a tag with a "-" (v1.2.3-rc1) makes a prerelease
// draft. scripts/release-flags.sh prints the extra gh release create
// flags for a tag; the workflow uses it and checks it in every run.

func TestReleaseFlags(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the release scripts run on Linux and macOS")
	}
	script := repoFile(t, filepath.Join("scripts", "release-flags.sh"))
	for _, c := range []struct{ tag, want string }{
		{"v0.0.0-rc1", "--prerelease\n"},
		{"v1.2.3-beta.2", "--prerelease\n"},
		{"v0.0.0", ""},
		{"v10.20.30", ""},
	} {
		out, err := runEnv(exec.Command("sh", script, c.tag), baseEnv(t, t.TempDir()))
		if err != nil || out != c.want {
			t.Errorf("release-flags.sh %s: %q, %v; want %q", c.tag, out, err, c.want)
		}
	}
	for _, args := range [][]string{{}, {""}, {"v1.0.0", "extra"}} {
		out, err := runEnv(exec.Command("sh", append([]string{script}, args...)...), baseEnv(t, t.TempDir()))
		if err == nil {
			t.Errorf("release-flags.sh %q: exit 0 (%q), want an error", args, out)
		}
	}
}

func TestReleaseWorkflowPrerelease(t *testing.T) {
	wf := workflowFile(t, "release.yml")
	s := step(t, job(t, wf, "release"), "create a draft release (not published)")
	inOrder(t, "draft step", s,
		`flags=$(sh scripts/release-flags.sh "$TAG")`,
		`gh release create "$TAG"`,
		`--draft --verify-tag $flags`,
	)
	// The release job runs the script from its own checkout.
	inOrder(t, "release job", job(t, wf, "release"),
		"actions/checkout@",
		"persist-credentials: false",
		"create a draft release (not published)",
	)
	self := step(t, job(t, wf, "build"), "prerelease flags (self-check)")
	inOrder(t, "self-check", self,
		`test "$(sh scripts/release-flags.sh v0.0.0-rc1)" = --prerelease`,
		`test -z "$(sh scripts/release-flags.sh v0.0.0)"`,
	)
	if t.Failed() {
		t.Logf("workflow:\n%s", wf)
	}
}
