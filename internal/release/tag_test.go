package release

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// releaseTags is the one accept/reject table for release tags. The rule is
// the release workflow's: ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$.
// oldCase marks the tags that the former case pattern of
// release-packaging.sh (v[0-9]*.[0-9]*.[0-9]* plus a character check)
// accepted although the workflow refuses them.
var releaseTags = []struct {
	tag     string
	accept  bool
	oldCase bool
}{
	{"v0.1.0", true, false},
	{"v1.2.3", true, false},
	{"v10.20.30", true, false},
	{"v01.2.3", true, false},
	{"v0.1.0-rc.1", true, false},
	{"v0.1.0-rc2", true, false},
	{"v1.2.3-RC.1", true, false},
	// The workflow's rule allows any dots after the hyphen; the former
	// character check of release-packaging.sh refused these two.
	{"v1.2.3-rc..1", true, false},
	{"v1.2.3-rc.", true, false},
	{"v1.2.3.4", false, true},
	{"v1.2.3x", false, true},
	{"v1.2.3-", false, true},
	{"v1a.2.3", false, true},
	{"v1.2b.3", false, true},
	{"v1.2.3-rc_1", false, false},
	{"v1.2.3+build", false, false},
	{"v1.2", false, false},
	{"1.2.3", false, false},
	{"V1.2.3", false, false},
	{"v1..2.3", false, false},
	{"v1.2.3/x", false, false},
	{"v1.2.3 ", false, false},
	{"v1.2.3\nv1.2.3", false, false},
	{"", false, false},
}

func TestReleaseTagRule(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the release scripts run on Linux and macOS")
	}
	script := repoFile(t, filepath.Join("scripts", "release-tag.sh"))
	for _, loc := range locales {
		for _, c := range releaseTags {
			t.Run(loc+"/"+strings.ReplaceAll(c.tag, "\n", `\n`), func(t *testing.T) {
				out, err := runEnv(exec.Command("sh", script, c.tag), baseEnv(t, t.TempDir(), "LC_ALL="+loc))
				if got := err == nil; got != c.accept {
					t.Errorf("release-tag.sh %q: accepted %v, want %v\n%s", c.tag, got, c.accept, out)
				}
				_, args := packagingArgs(t)
				args[0] = c.tag
				out, err = runPackaging(t, loc, args)
				if got := err == nil; got != c.accept {
					t.Errorf("release-packaging.sh %q: accepted %v, want %v (old case pattern accepted it: %v)\n%s", c.tag, got, c.accept, c.oldCase, out)
				}
			})
		}
	}
}

// The workflow checks the tag with the same script, so the rule has one source.
func TestReleaseWorkflowTagRule(t *testing.T) {
	b, err := os.ReadFile(repoFile(t, filepath.Join(".github", "workflows", "release.yml")))
	if err != nil {
		t.Fatal(err)
	}
	wf := string(b)
	if !strings.Contains(wf, `if ! sh scripts/release-tag.sh "$REF_NAME"; then`) {
		t.Error(`release.yml does not check the tag with scripts/release-tag.sh`)
	}
	if strings.Contains(wf, `v[0-9]+\.`) {
		t.Error("release.yml keeps its own copy of the tag pattern")
	}
	pkg, err := os.ReadFile(repoFile(t, filepath.Join("scripts", "release-packaging.sh")))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pkg), `sh "$root/scripts/release-tag.sh" "$tag"`) {
		t.Error("release-packaging.sh does not check the tag with scripts/release-tag.sh")
	}
}

// The formula states its version, filled from the tag.
func TestFormulaVersion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the packaging script runs on Linux and macOS")
	}
	b, err := os.ReadFile(repoFile(t, filepath.Join("packaging", "homebrew", "pqcheck.rb.in")))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "\n  version \"@VERSION@\"\n") {
		t.Errorf("pqcheck.rb.in has no version line:\n%s", b)
	}
	_, args := packagingArgs(t)
	args[0] = "v0.1.0-rc.2"
	if out, err := runPackaging(t, "C", args); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	rb, err := os.ReadFile(filepath.Join(args[5], "homebrew", "pqcheck.rb"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rb), "\n  version \"0.1.0-rc.2\"\n") {
		t.Errorf("filled formula has no version \"0.1.0-rc.2\":\n%s", rb)
	}
}
