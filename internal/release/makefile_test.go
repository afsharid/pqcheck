package release

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// fakeGo is a go command for the Makefile tests. It records its arguments
// in $FAKE_LOG, one per line and "---" after each call. A call with -run
// prints $FAKE_RUN_OUT and exits $FAKE_RUN_EXIT; any other call prints ok.
const fakeGo = `#!/bin/sh
for a in "$@"; do printf '%s\n' "$a"; done >> "$FAKE_LOG"
echo --- >> "$FAKE_LOG"
for a in "$@"; do
	if [ "$a" = -run ]; then
		printf '%s\n' "$FAKE_RUN_OUT"
		exit "${FAKE_RUN_EXIT:-0}"
	fi
done
echo "ok  	github.com/afsharid/pqcheck/internal/sshcheck	0.1s"
`

// makeTest runs "make test" from the repository's Makefile with fakeGo
// first on PATH. It returns the output, the error and the go calls.
func makeTest(t *testing.T, runOut, runExit string) (string, error, [][]string) {
	t.Helper()
	mk, err := exec.LookPath("make")
	if err != nil {
		t.Skip("make not found")
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(fakeGo), 0o755); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(t.TempDir(), "calls")
	cmd := exec.Command(mk, "-s", "-f", repoFile(t, "Makefile"), "test")
	cmd.Dir = repoFile(t, "")
	env := []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"FAKE_LOG=" + log, "FAKE_RUN_OUT=" + runOut, "FAKE_RUN_EXIT=" + runExit}
	out, err := runEnv(cmd, env)
	b, rerr := os.ReadFile(log)
	if rerr != nil {
		t.Fatalf("no go call recorded: %v\n%s", rerr, out)
	}
	var calls [][]string
	var cur []string
	for _, l := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		if l == "---" {
			calls = append(calls, cur)
			cur = nil
			continue
		}
		cur = append(cur, l)
	}
	return out, err, calls
}

// flag returns the value after name in args, or "".
func flag(args []string, name string) string {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

// realSSHTests returns the real-ssh known_hosts tests in internal/sshcheck:
// the Test functions whose name starts with TestKnownHosts and holds RealSSH.
// It also returns every Test function name in the package.
func realSSHTests(t *testing.T) (real, all []string) {
	t.Helper()
	files, err := filepath.Glob(repoFile(t, filepath.Join("internal", "sshcheck", "*_test.go")))
	if err != nil || len(files) == 0 {
		t.Fatalf("no test files: %v", err)
	}
	re := regexp.MustCompile(`(?m)^func (Test\w+)\(t \*testing\.T\)`)
	for _, f := range files {
		for _, m := range re.FindAllStringSubmatch(readText(t, f), -1) {
			all = append(all, m[1])
			if strings.HasPrefix(m[1], "TestKnownHosts") && strings.Contains(m[1], "RealSSH") {
				real = append(real, m[1])
			}
		}
	}
	sort.Strings(real)
	return real, all
}

const skipLine = "    knownhostsrealssh_test.go:40: SKIPPED: the real-ssh comparison did not run: no OpenSSH client"

// TestMakeTestShowsRealSSHSkip: go test without -v prints only "ok" for a
// package, so a skipped real-ssh comparison looked like a pass in make
// check. make test runs the rest of the suite with the real-ssh tests
// skipped, then the real-ssh tests alone with -v, and prints their SKIPPED
// or summary line. Each test runs once.
func TestMakeTestShowsRealSSHSkip(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake go is a sh script; Windows runs the AGENTS.md fallback, not make")
	}
	out, err, calls := makeTest(t, "=== RUN   TestKnownHostsAgainstRealSSH\n"+skipLine+"\n--- SKIP: TestKnownHostsAgainstRealSSH (0.00s)\nPASS", "0")
	if err != nil {
		t.Fatalf("make test: %v\n%s", err, out)
	}
	if !strings.Contains(out, skipLine) {
		t.Errorf("make test output has no SKIPPED line:\n%s", out)
	}
	if len(calls) != 2 {
		t.Fatalf("go was called %d times, want 2: %q", len(calls), calls)
	}
	suite, real := calls[0], calls[1]
	if flag(suite, "-run") != "" || !contains(suite, "./...") {
		t.Errorf("first call is not the whole suite: %q", suite)
	}
	skip, run := flag(suite, "-skip"), flag(real, "-run")
	if skip == "" || skip != run {
		t.Fatalf("the suite must skip exactly what the second call runs: -skip %q, -run %q", skip, run)
	}
	if !contains(real, "-v") || !contains(real, "-count=1") {
		t.Errorf("the real-ssh call needs -v and -count=1 (no cached line): %q", real)
	}
	re, err := regexp.Compile(run)
	if err != nil {
		t.Fatalf("-run %q: %v", run, err)
	}
	want, all := realSSHTests(t)
	if len(want) == 0 {
		t.Fatal("no real-ssh known_hosts test found")
	}
	var got []string
	for _, n := range all {
		if re.MatchString(n) {
			got = append(got, n)
		}
	}
	sort.Strings(got)
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("-run %q selects %q, want %q", run, got, want)
	}
}

// TestMakeTestRealSSHFailure: a failing real-ssh test fails make test and
// its output is shown; so does a run that prints neither a SKIPPED nor a
// summary line.
func TestMakeTestRealSSHFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake go is a sh script; Windows runs the AGENTS.md fallback, not make")
	}
	fail := "    knownhostsrealssh_test.go:99: ssh neither refused nor authenticated\nFAIL"
	out, err, _ := makeTest(t, fail, "1")
	if err == nil {
		t.Errorf("make test passed with a failing real-ssh test:\n%s", out)
	}
	if !strings.Contains(out, "ssh neither refused nor authenticated") {
		t.Errorf("the failing test's output is not shown:\n%s", out)
	}
	out, err, _ = makeTest(t, "PASS", "0")
	if err == nil {
		t.Errorf("make test passed without a SKIPPED or summary line:\n%s", out)
	}
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
