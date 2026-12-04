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

// S4 of round S. At its timeout or output limit pqcheck stops ssh itself;
// a process ssh started, such as a ProxyCommand, is not stopped
// (TestRunSSHWaitDelay shows a grandchild still running). README says so.
func TestReadmeSSHStopsOnlySSH(t *testing.T) {
	r := readme(t)
	for _, w := range []string{
		"pqcheck stops only ssh itself",
		"a process ssh started, such as a `ProxyCommand` or `ProxyJump` connection, can keep running after pqcheck has returned",
	} {
		if !strings.Contains(r, w) {
			t.Errorf("README.md lacks %q", w)
		}
	}
}
