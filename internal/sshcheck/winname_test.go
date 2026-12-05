package sshcheck

import (
	"strings"
	"testing"
	"unicode"
)

// W5 of round W. Windows cannot create a file or directory whose name holds
// a control character (a tab among them) or one of : * ? " < > |, or ends
// in a space or a dot (CI run 47368620998: "mkdir ...\c d<TAB>e: The
// filename, directory name, or volume label syntax is incorrect"). A test
// that creates a path checks the part it names with winName on every
// system, so such a name fails here and not first on the Windows runner.
func winName(t *testing.T, rel string) {
	t.Helper()
	if part := winNameBad(rel); part != "" {
		t.Errorf("the test creates %q: Windows cannot create the name %q", rel, part)
	}
}

// winNameBad returns the first name in rel that Windows cannot create.
func winNameBad(rel string) string {
	for _, part := range strings.Split(strings.ReplaceAll(rel, `\`, "/"), "/") {
		if part == "." || part == ".." {
			continue
		}
		bad := strings.ContainsAny(part, `:*?"<>|`) || strings.HasSuffix(part, " ") || strings.HasSuffix(part, ".")
		for _, r := range part {
			bad = bad || unicode.IsControl(r)
		}
		if bad {
			return part
		}
	}
	return ""
}

func TestWinNameBad(t *testing.T) {
	for _, ok := range []string{"a b/c", "a  b/revoked", "Jane Doe/.ssh/known_hosts", "../x", "100%/revoked"} {
		if part := winNameBad(ok); part != "" {
			t.Errorf("%q: refused %q; want accepted", ok, part)
		}
	}
	for _, no := range []string{"c d\te/revoked", "a /revoked", "x./y", "a:b", "q?", "p|q", "a\x01b"} {
		if winNameBad(no) == "" {
			t.Errorf("%q accepted; want refused", no)
		}
	}
}
