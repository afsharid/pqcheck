package sshcheck

import (
	"context"
	"os"
	"strings"
	"testing"
)

// S11 of round S: the diff's lines pass through report.Escape like every
// other field, a TAB excepted, so a config line with ESC or U+202E cannot
// move the cursor or reorder what is shown.
func TestUnifiedDiffEscapesLines(t *testing.T) {
	old := "# a\x1b[2Jb\u202ec\x07\n\tUser me\n"
	got := unifiedDiff("c", []byte(old), true, []byte(old+"Host *\n"))
	for _, want := range []string{` # a\x1b[2Jb\u202ec\x07` + "\n", " \tUser me\n", "+Host *\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("diff lacks %q:\n%s", want, got)
		}
	}
	for _, bad := range []string{"\x1b", "\u202e", "\x07"} {
		if strings.Contains(got, bad) {
			t.Errorf("diff holds %q raw:\n%q", bad, got)
		}
	}
}

// FAKE ssh. The escape is for the eye only: --apply writes the file's own
// bytes back as they were, ESC included.
func TestFixFakeDiffEscapeWritesRawBytes(t *testing.T) {
	home, fx, out := oneFake(t)
	const orig = "# note \x1b[1mbold\x1b[0m \u202e\n\tUser me\n"
	cfg := writeCfg(t, home, orig)
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(b), orig) {
		t.Errorf("the file's own lines changed:\n%q", b)
	}
	if strings.ContainsAny(out.String(), "\x1b\u202e") {
		t.Errorf("output holds a raw ESC or U+202E:\n%q", out)
	}
	if !strings.Contains(out.String(), `# note \x1b[1mbold\x1b[0m \u202e`) {
		t.Errorf("output lacks the escaped line:\n%s", out)
	}
}

// README no longer says the diff's lines are shown as they are.
func TestReadmeDiffLinesEscaped(t *testing.T) {
	r := readme(t)
	if strings.Contains(r, "the diff's lines are the config file's own and are shown as they are") {
		t.Error("README says the diff's lines are shown as they are")
	}
	if !strings.Contains(r, "the diff's lines too, a TAB excepted") {
		t.Error(`README lacks "the diff's lines too, a TAB excepted"`)
	}
}
