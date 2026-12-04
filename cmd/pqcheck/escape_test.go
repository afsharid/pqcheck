package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// rawControl reports whether s holds ESC, BEL or U+202E as they are.
func rawControl(s string) bool {
	return strings.ContainsAny(s, "\x1b\x07\u202e")
}

// D3 of round S: the flag package writes an unknown flag, a bad value and
// the usage text to stderr; pqcheck passes all of it through
// report.Escape, so a flag name cannot move the cursor or reorder the
// line. Newlines and TABs of the usage text stay.
func TestFlagErrorsEscaped(t *testing.T) {
	stubFix(t, 0)
	stubAudit(t)
	for _, args := range [][]string{
		{"fix", "--\x1b[31mx"},
		{"fix", "-a\u202epply"},
		{"audit", "--\x1b]0;t\x07"},
		{"audit", "--json=\x1b[2J"},
		{"verify", "ssh", "--\x1b[31m"},
		{"verify", "tls", "--\u202ex"},
	} {
		var out, errOut strings.Builder
		if code := run(args, &out, &errOut); code != 2 {
			t.Errorf("%q: exit %d, want 2", args, code)
		}
		if rawControl(errOut.String()) {
			t.Errorf("%q: stderr holds a control character raw:\n%q", args, errOut.String())
		}
		if !strings.Contains(errOut.String(), `\x1b`) && !strings.Contains(errOut.String(), `\u202e`) {
			t.Errorf("%q: stderr lacks the escaped character:\n%s", args, errOut.String())
		}
		if !strings.Contains(errOut.String(), "\n") || !strings.Contains(errOut.String(), "\t") {
			t.Errorf("%q: the usage text lost its newlines or TABs:\n%q", args, errOut.String())
		}
	}
}

// ctrlWriter fails with an error that holds control characters.
type ctrlWriter struct{}

func (ctrlWriter) Write([]byte) (int, error) {
	return 0, errors.New("write /dev/\x1b[31mtty\u202e: broken")
}

// D3 of round S: the error of a failed output write is escaped too.
func TestWriteErrorEscaped(t *testing.T) {
	stubFix(t, 0)
	for _, args := range [][]string{{"fix"}, {"audit"}} {
		stubAudit(t)
		var errOut strings.Builder
		if code := run(args, ctrlWriter{}, &errOut); code != 2 {
			t.Errorf("%q: exit %d, want 2", args, code)
		}
		if rawControl(errOut.String()) || !strings.Contains(errOut.String(), `/dev/\x1b[31mtty\u202e: broken`) {
			t.Errorf("%q: stderr %q", args, errOut.String())
		}
	}
}

// G2 of round S: --help states exit 1 of fix as README does.
func TestUsageFixExitOneMatchesReadme(t *testing.T) {
	const phrase = "or no backup or no usable undo record to undo"
	b, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(strings.Fields(string(b)), " "), phrase) {
		t.Fatalf("README.md no longer says %q", phrase)
	}
	if !strings.Contains(strings.Join(strings.Fields(usage), " "), "rolled back, "+phrase+", 2 usage error") {
		t.Errorf("usage does not say %q for fix exit 1", phrase)
	}
}

// U2 of round U: a failed write of the version line is escaped too.
func TestVersionWriteErrorEscaped(t *testing.T) {
	var errOut strings.Builder
	if code := run([]string{"version"}, ctrlWriter{}, &errOut); code != 2 {
		t.Errorf("exit %d, want 2", code)
	}
	if rawControl(errOut.String()) || !strings.Contains(errOut.String(), `/dev/\x1b[31mtty\u202e: broken`) {
		t.Errorf("stderr %q", errOut.String())
	}
}

// U2 of round U: net.SplitHostPort names the whole argument in its error,
// so the usage error of verify tls is escaped. ParseTarget refuses control
// characters before that, but not U+202E.
func TestVerifyTLSTargetErrorEscaped(t *testing.T) {
	var out, errOut strings.Builder
	if code := run([]string{"verify", "tls", "\u202ea]:1"}, &out, &errOut); code != 2 {
		t.Errorf("exit %d, want 2", code)
	}
	if rawControl(errOut.String()) || !strings.Contains(errOut.String(), `\u202e`) {
		t.Errorf("stderr %q", errOut.String())
	}
}
