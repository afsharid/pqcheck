package release

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Item 7 of round 3: the signing key reaches one step of one job. The
// build job has no secret, keeps no git credentials and uses no Go cache;
// the sign job runs on a tag push only, in the environment "release",
// checks that the tagged commit is on main, checks the build's digests
// and only then signs. A dry run shows the ancestor check without any
// environment or secret.

// gitRepo makes a repository with main A-B, a side commit C on A, and
// refs/remotes/origin/main at B. It returns the directory, the commits
// and the environment that runs git there.
func gitRepo(t *testing.T) (dir string, c map[string]string, env []string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not found")
	}
	dir = t.TempDir()
	env = baseEnv(t, t.TempDir(),
		"GIT_CONFIG_GLOBAL="+filepath.Join(t.TempDir(), "none"), "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid")
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		out, err := runEnv(cmd, env)
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(out)
	}
	git("init", "-q", "-b", "main")
	c = map[string]string{}
	git("commit", "-q", "--allow-empty", "-m", "A")
	c["A"] = git("rev-parse", "HEAD")
	git("commit", "-q", "--allow-empty", "-m", "B")
	c["B"] = git("rev-parse", "HEAD")
	git("update-ref", "refs/remotes/origin/main", c["B"])
	git("switch", "-q", "-c", "side", c["A"])
	git("commit", "-q", "--allow-empty", "-m", "C")
	c["C"] = git("rev-parse", "HEAD")
	git("tag", "-a", "v0.0.1", "-m", "v0.0.1", c["B"])
	git("tag", "-a", "v0.0.2", "-m", "v0.0.2", c["C"])
	return dir, c, env
}

func TestReleaseAncestor(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the release scripts run on Linux and macOS")
	}
	dir, c, env := gitRepo(t)
	script := repoFile(t, filepath.Join("scripts", "release-ancestor.sh"))
	run := func(args ...string) (string, error) {
		cmd := exec.Command("sh", append([]string{script}, args...)...)
		cmd.Dir = dir
		return runEnv(cmd, env)
	}
	for _, ok := range [][]string{
		{c["B"], "origin/main"},
		{c["A"], "origin/main"},
		{"v0.0.1", "origin/main"},
	} {
		if out, err := run(ok...); err != nil {
			t.Errorf("%v: %v, want exit 0\n%s", ok, err, out)
		}
	}
	for _, bad := range []struct {
		args []string
		msg  string
	}{
		{[]string{c["C"], "origin/main"}, "is not on origin/main"},
		{[]string{"v0.0.2", "origin/main"}, "is not on origin/main"},
		{[]string{c["B"], "origin/missing"}, "no ref origin/missing"},
		{[]string{strings.Repeat("0", 40), "origin/main"}, "is not a commit"},
		{[]string{c["B"]}, "usage"},
	} {
		out, err := run(bad.args...)
		if err == nil || !strings.Contains(out, bad.msg) {
			t.Errorf("%v: %v, want an error saying %q\n%s", bad.args, err, bad.msg, out)
		}
	}
}

// installIf and releaseIf are the whole if: lines of the install and
// release jobs.
const (
	installIf = "    if: ${{ !cancelled() && needs.build.result == 'success' && (needs.sign.result == 'success' || (needs.sign.result == 'skipped' && needs.build.outputs.mode == 'dry-run')) }}"
	releaseIf = "    if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')"
)

// signJobProblems says how the sign job of workflow text wf is looser
// than it must be; nil when it is not.
func signJobProblems(wf string) []string {
	var p []string
	bad := func(format string, a ...any) { p = append(p, fmt.Sprintf(format, a...)) }
	sign, ok := jobText(wf, "sign")
	if !ok {
		return []string{"no sign job"}
	}
	for _, w := range []string{
		"    if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')\n",
		"    needs: build\n",
		"    environment: release\n",
		"    permissions:\n      contents: read\n",
	} {
		if !strings.Contains(sign, w) {
			bad("sign job lacks %q", w)
		}
	}
	for _, no := range []string{"setup-go", "release-build.sh", "go build", "go run", "go test"} {
		if strings.Contains(sign, no) {
			bad("sign job holds %q", no)
		}
	}
	if w, before, ok := findInOrder(sign,
		"fetch-depth: 0",
		`sh scripts/release-ancestor.sh "$GITHUB_SHA" origin/main`,
		"actions/download-artifact@",
		`sh scripts/release-check.sh out/dist . "$SUMS_SHA256"`,
		"release/allowed_signers is not committed",
		"RELEASE_SIGNING_KEY: ${{ secrets.RELEASE_SIGNING_KEY }}",
		"umask 077",
		`sh scripts/release-sign.sh sign "$key" out/dist`,
		`rm -f "$key"`,
		"      - name: remove the signing key file\n        if: always()\n        run: rm -f \"$RUNNER_TEMP/release-signing-key\"\n",
		"sh scripts/release-sign.sh verify release/allowed_signers out/dist",
		"actions/upload-artifact@",
	); !ok {
		bad("sign job: %q missing or not after %q", w, before)
	}
	// The job runs on a tag push only, every step runs, and only the
	// step that removes the key file has an if:, always().
	if got, want := jobIf(sign), releaseIf+"\n        if: always()"; got != want {
		bad("the sign job's if: lines are\n%s\nwant\n%s", got, want)
	}
	if rm, ok := stepText(sign, "remove the signing key file"); !ok || jobIf(rm) != "        if: always()" {
		bad("the step that removes the signing key file does not have if: always()")
	}
	if strings.Contains(sign, "continue-on-error") {
		bad("the sign job holds continue-on-error")
	}
	// The word secrets appears once in the whole workflow, in the env of
	// the one step that signs.
	if n := secretRefs(uncomment(wf)); n != 1 {
		bad("%d uses of secrets in release.yml, want 1", n)
	}
	if key, ok := stepText(sign, "sign SHA256SUMS (release key)"); !ok {
		bad("the sign job has no step \"sign SHA256SUMS (release key)\"")
	} else if !strings.Contains(key, "        env:\n          RELEASE_SIGNING_KEY: ${{ secrets.RELEASE_SIGNING_KEY }}\n") || secretRefs(key) != 1 {
		bad("the signing step does not take the key, and only the key, from its env:\n%s", key)
	}
	if n := strings.Count(wf, "environment:"); n != 1 {
		bad("%d environment references in release.yml, want 1 (the sign job)", n)
	}
	// The allow-list: the sign job word for word, no environment and no
	// secrets anywhere else (X4 of round X).
	return append(p, workflowProblems(wf, true)...)
}

func TestReleaseWorkflowSignJob(t *testing.T) {
	wf := workflowFile(t, "release.yml")
	defer func() {
		if t.Failed() {
			t.Logf("workflow:\n%s", wf)
		}
	}()

	build := job(t, wf, "build")
	if secretRefs(build) != 0 {
		t.Error("the build job references a secret")
	}
	for _, j := range []string{"build", "install", "release", "sign", "ancestor-dry-run"} {
		text := job(t, wf, j)
		if n, m := strings.Count(text, "actions/checkout@"), strings.Count(text, "persist-credentials: false"); n != m {
			t.Errorf("job %s: %d checkouts, %d with persist-credentials: false", j, n, m)
		}
		if n, m := strings.Count(text, "actions/setup-go@"), strings.Count(text, "cache: false"); n != m {
			t.Errorf("job %s: %d setup-go steps, %d with cache: false", j, n, m)
		}
	}
	inOrder(t, "build checkout", build, "actions/checkout@", "persist-credentials: false", "actions/setup-go@", "cache: false")
	// The dry run still signs, with a throwaway key.
	if !strings.Contains(step(t, build, "sign SHA256SUMS (dry run)"), "if: steps.mode.outputs.mode == 'dry-run'") {
		t.Error("the dry-run signature is not limited to the dry run")
	}

	for _, p := range signJobProblems(wf) {
		t.Error(p)
	}

	// install and release take the signed artifact; a dry run, where sign
	// is skipped, still installs, but not after a red build.
	install := job(t, wf, "install")
	for _, w := range []string{
		"    needs: [build, sign]\n",
		"needs.build.result == 'success'",
		"needs.sign.result == 'success'",
		"needs.sign.result == 'skipped' && needs.build.outputs.mode == 'dry-run'",
	} {
		if !strings.Contains(install, w) {
			t.Errorf("install job lacks %q", w)
		}
	}
	if !strings.Contains(job(t, wf, "release"), "    needs: [build, sign, install]\n") {
		t.Error("the release job does not wait for sign")
	}
	// The whole if: line, word for word: a dropped !cancelled(), a moved
	// parenthesis or a lost tag gate is a different line.
	if got := jobIf(install); !strings.HasPrefix(got, installIf+"\n") {
		t.Errorf("install job's if: is\n%s\nwant first\n%s", got, installIf)
	}
	if got := jobIf(job(t, wf, "release")); got != releaseIf {
		t.Errorf("release job's if: is\n%s\nwant only\n%s", got, releaseIf)
	}

	dry := job(t, wf, "ancestor-dry-run")
	if secretRefs(dry) != 0 || strings.Contains(dry, "environment") {
		t.Error("the dry-run ancestor job touches a secret or an environment")
	}
	inOrder(t, "dry-run ancestor job", dry,
		"if: ${{ !(github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')) }}",
		"fetch-depth: 0",
		"persist-credentials: false",
		"git rev-parse --verify origin/main",
		`sh scripts/release-ancestor.sh "$(git merge-base HEAD origin/main)" origin/main`,
		"git commit-tree",
		`if sh scripts/release-ancestor.sh "$other" origin/main; then`,
		`if sh scripts/release-ancestor.sh HEAD origin/no-such-branch; then`,
	)
}
