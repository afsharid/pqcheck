package sshcheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// readme returns README.md with white space collapsed to single spaces, so
// a sentence matches however its lines wrap.
func readme(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(strings.Fields(string(b)), " ")
}

// S4 of round S, corrected in U4 of round U. At its timeout or output
// limit pqcheck stops the program it started; a process that program
// started is not stopped (TestRunSSHWaitDelay shows a grandchild still
// running). pqcheck runs ssh only with -V, -Q kex and -G, which exit before
// OpenSSH would connect (docs/FACTS.md; fakeSSHRaw checks every run), so no
// ProxyCommand or ProxyJump starts. README names what can be left behind:
// a wrapper found on PATH is in the same place as one given with --ssh (W3
// of round W).
func TestReadmeSSHStopsOnlySSH(t *testing.T) {
	r := readme(t)
	for _, w := range []string{
		"pqcheck stops only the program it started",
		"OpenSSH prints and exits on each of them before it would connect, so no `ProxyCommand`, `ProxyJump` or `KnownHostsCommand` starts",
		"a process started by the ssh program pqcheck runs when that program is not OpenSSH itself: a wrapper script you gave with `--ssh`, or one pqcheck found as `ssh` on `PATH`",
		"the command of a `Match exec` in a file the scan missed, on Windows' own OpenSSH",
	} {
		if !strings.Contains(r, w) {
			t.Errorf("README.md lacks %q", w)
		}
	}
	if w := "such as a `ProxyCommand` or `ProxyJump` connection"; strings.Contains(r, w) {
		t.Errorf("README.md still says %q; pqcheck never makes ssh connect", w)
	}
}
