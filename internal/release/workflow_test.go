package release

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The workflow tests read .github/workflows/*.yml as text. They split a
// workflow into jobs and a job into steps by indentation, as the files are
// written: a job id at two spaces under "jobs:", a step at "      - ".

// readText returns a text file's contents. Git may check the repository's
// text files out with CRLF line ends on Windows (.gitattributes pins only
// some of them); the tests compare text with LF line ends.
func readText(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

// workflowFile returns one workflow's text.
func workflowFile(t *testing.T, name string) string {
	t.Helper()
	return readText(t, repoFile(t, filepath.Join(".github", "workflows", name)))
}

// job returns the lines of job id in wf, its header included, without
// comments (uncomment).
func job(t *testing.T, wf, id string) string {
	t.Helper()
	j, ok := jobText(wf, id)
	if !ok {
		t.Fatalf("no job %q", id)
	}
	return j
}

// jobText is job without a test: ok is false when wf has no job id.
func jobText(wf, id string) (string, bool) {
	lines := strings.Split(uncomment(wf), "\n")
	in, start := false, -1
	for i, l := range lines {
		if l == "jobs:" {
			in = true
			continue
		}
		if !in {
			continue
		}
		if start < 0 {
			if l == "  "+id+":" {
				start = i
			}
			continue
		}
		if len(l) > 2 && l[:2] == "  " && l[2] != ' ' && l[2] != '#' {
			return strings.Join(lines[start:i], "\n"), true
		}
	}
	if start < 0 {
		return "", false
	}
	return strings.Join(lines[start:], "\n"), true
}

// steps returns the steps of a job, each as its own text, without
// comments.
func steps(j string) []string {
	var out []string
	var cur []string
	in := false
	for _, l := range strings.Split(uncomment(j), "\n") {
		if l == "    steps:" {
			in = true
			continue
		}
		if !in {
			continue
		}
		if strings.HasPrefix(l, "      - ") {
			if cur != nil {
				out = append(out, strings.Join(cur, "\n"))
			}
			cur = []string{l}
			continue
		}
		if cur != nil {
			cur = append(cur, l)
		}
	}
	if cur != nil {
		out = append(out, strings.Join(cur, "\n"))
	}
	return out
}

// step returns the step whose name is name.
func step(t *testing.T, j, name string) string {
	t.Helper()
	s, ok := stepText(j, name)
	if !ok {
		t.Fatalf("no step %q", name)
	}
	return s
}

// stepText is step without a test: ok is false when j has no such step.
func stepText(j, name string) (string, bool) {
	for _, s := range steps(j) {
		if strings.HasPrefix(s, "      - name: "+name+"\n") {
			return s, true
		}
	}
	return "", false
}

// inOrder fails unless each of want is in s, each after the one before.
func inOrder(t *testing.T, what, s string, want ...string) {
	t.Helper()
	if w, before, ok := findInOrder(s, want...); !ok {
		t.Errorf("%s: %q missing or not after %q", what, w, before)
	}
}

// findInOrder reports whether each of want is in s without its comments,
// each after the one before; if not, it returns the first one missing and
// the text before.
func findInOrder(s string, want ...string) (missing, before string, ok bool) {
	s = uncomment(s)
	at := 0
	for _, w := range want {
		i := strings.Index(s[at:], w)
		if i < 0 {
			return w, s[:at], false
		}
		at += i + len(w)
	}
	return "", "", true
}

// secretRefs counts the uses of the word secrets in s without its
// comments: the property form secrets.NAME, the index form
// secrets['NAME'], the whole context as in toJSON(secrets), and
// secrets: inherit.
func secretRefs(s string) int {
	return len(secretRef.FindAllString(uncomment(s), -1))
}

var secretRef = regexp.MustCompile(`\bsecrets\b`)

// jobIf returns the if: lines of job text j without comments, the job's
// own and its steps', joined.
func jobIf(j string) string {
	var out []string
	for _, l := range strings.Split(uncomment(j), "\n") {
		if ifKey.MatchString(l) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// ifKey matches a line whose key is if, quoted or not.
var ifKey = regexp.MustCompile(`^\s*(- )?\s*["']?if["']?\s*:`)

// W1 of round S: the Windows runner checks the workflows out with CRLF line
// ends, and job() found no job at all. A CRLF copy reads as the LF file.
func TestReadTextCRLF(t *testing.T) {
	lf := workflowFile(t, "ci.yml")
	p := filepath.Join(t.TempDir(), "ci.yml")
	if err := os.WriteFile(p, []byte(strings.ReplaceAll(lf, "\n", "\r\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	got := readText(t, p)
	if strings.Contains(got, "\r") {
		t.Errorf("readText keeps CR in a CRLF file")
	}
	if got != strings.ReplaceAll(lf, "\r\n", "\n") {
		t.Errorf("readText of a CRLF copy differs from the LF text")
	}
	job(t, got, "check")
}

// A2 of round 3: the macOS runner's ~/.ssh is writable by group or others.
// The step first shows that fix refuses it and writes nothing (item 12 on
// a real home), then tightens the directory and does the round trip.
func TestCIMacOSRunnerHomeLooseSSHDir(t *testing.T) {
	s := step(t, job(t, workflowFile(t, "ci.yml"), "check"), "fix end to end (macOS runner home)")
	for _, w := range []string{
		`if [ "${GITHUB_ACTIONS:-}" != true ]; then`,
		`had_dir=no; [ -d "$HOME/.ssh" ] && had_dir=yes`,
		`if [ $had_dir = no ]; then test ! -e "$HOME/.ssh"; fi`,
	} {
		if !strings.Contains(s, w) {
			t.Errorf("step lacks %q", w)
		}
	}
	inOrder(t, "loose ~/.ssh", s,
		`-perm -020 -o -perm -002`,
		`./pqcheck-ci fix --ssh /usr/bin/ssh`,
		`test "$code" -eq 1`,
		`grep -qF refused`,
		`grep -qF 'writable by group or others'`,
		`./pqcheck-ci fix --apply --ssh /usr/bin/ssh`,
		`test "$code" -eq 1`,
		`test "$(ls -A "$HOME/.ssh" | sort)" = "$before"`,
		`chmod go-w "$HOME/.ssh"`,
		`bash scripts/ssh-verdict.sh before unprotected`,
	)
	if t.Failed() {
		t.Logf("step:\n%s", s)
	}
}
