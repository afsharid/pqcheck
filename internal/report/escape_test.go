package report

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
)

// detailLine renders one finding whose Detail is v and returns the text
// after "detail:" on its line, or the whole output when that line is
// missing.
func detailLine(t *testing.T, v string) string {
	t.Helper()
	var b bytes.Buffer
	if err := Render(&b, []finding.Finding{{ID: "x", Title: "T", Status: finding.Unknown, Detail: v}}, Text); err != nil {
		t.Fatal(err)
	}
	const head = "[unknown] T\n  detail:   "
	out := b.String()
	if !strings.HasPrefix(out, head) || !strings.HasSuffix(out, "\n") {
		return out
	}
	return strings.TrimSuffix(strings.TrimPrefix(out, head), "\n")
}

// Text output shows control, bidirectional and line separator characters,
// and bytes that are not UTF-8, as visible Go-style escapes. Other text,
// the backslash included, stays as it is.
func TestTextEscapesControls(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"plain", "plain"},
		{`back\slash \x1b`, `back\slash \x1b`},
		{"çğü 日本 é", "çğü 日本 é"},
		{"\u200d\u00a0", "\u200d\u00a0"},
		{"a\x1b[31mb", `a\x1b[31mb`},
		{"\x00\x01\x1f", `\x00\x01\x1f`},
		{"a\nb\rc\td", `a\nb\rc\td`},
		{"\x7f", `\x7f`},
		{"\u0080\u0085\u009b\u009f", `\u0080\u0085\u009b\u009f`},
		{"\u061c", `\u061c`},
		{"\u200e\u200f", `\u200e\u200f`},
		{"\u202a\u202b\u202c\u202d\u202e", `\u202a\u202b\u202c\u202d\u202e`},
		{"\u2066\u2067\u2068\u2069", `\u2066\u2067\u2068\u2069`},
		{"\u2028\u2029", `\u2028\u2029`},
		{"\xff", `\xff`},
		{"a\xc3", `a\xc3`},
		{"\xe2\x80", `\xe2\x80`},
		{"\xed\xa0\x80", `\xed\xa0\x80`},
	} {
		if got := detailLine(t, tc.in); got != tc.want {
			t.Errorf("detail %q printed as %q, want %q", tc.in, got, tc.want)
		}
	}
}

// S5 of round S. Invisible format characters a terminal draws as nothing
// are shown too: the tag characters U+E0000 to U+E007F, the interlinear
// annotation characters U+FFF9 to U+FFFB, ZERO WIDTH SPACE U+200B, WORD
// JOINER U+2060, ZERO WIDTH NO-BREAK SPACE U+FEFF and MONGOLIAN VOWEL
// SEPARATOR U+180E. ZWNJ U+200C and ZWJ U+200D stay: scripts and emoji
// need them. A rune above U+FFFF is shown as \UHHHHHHHH.
func TestTextEscapesInvisibleFormat(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"\U000e0000\U000e0041\U000e007f", `\U000e0000\U000e0041\U000e007f`},
		{"\ufff9\ufffa\ufffb", `\ufff9\ufffa\ufffb`},
		{"a\u200bb", `a\u200bb`},
		{"\u2060", `\u2060`},
		{"\ufeff", `\ufeff`},
		{"\u180e", `\u180e`},
		{"\u200c\u200d", "\u200c\u200d"},
		{"\U000e0080 \ufff8 \ufffc \U0001f600", "\U000e0080 \ufff8 \ufffc \U0001f600"},
	} {
		if got := detailLine(t, tc.in); got != tc.want {
			t.Errorf("detail %q printed as %q, want %q", tc.in, got, tc.want)
		}
	}
}

// Every text value goes through the escape, and no value can start a line
// of its own: a newline inside a value cannot forge a finding.
func TestTextEscapesEveryField(t *testing.T) {
	const evil = "x\x1b[2J\u202e\n[protected] forged"
	f := finding.Finding{ID: "x", Status: finding.Unknown,
		Title: evil, Evidence: evil, Client: evil, Version: evil, Detail: evil, HostIdentity: evil, Fix: evil,
		NamedHosts: &finding.NamedHosts{
			Checked: true,
			Classical: []finding.NamedHost{
				{Host: evil, FirstPreference: evil, Reason: evil},
			},
			Summary: evil,
		}}
	var b bytes.Buffer
	if err := Render(&b, []finding.Finding{f}, Text); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if strings.ContainsAny(out, "\x1b\u202e") {
		t.Errorf("raw ESC or U+202E in text output:\n%q", out)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 9 {
		t.Errorf("%d lines, want 9 (title, six fields, one host line, the named-hosts line):\n%s", len(lines), out)
	}
	for _, l := range lines {
		if strings.HasPrefix(l, "[protected]") {
			t.Errorf("a value produced the line %q", l)
		}
	}
	if want := `[unknown] x\x1b[2J\u202e\n[protected] forged`; lines[0] != want {
		t.Errorf("title line %q, want %q", lines[0], want)
	}
}

// JSON keeps its format: valid, no raw ESC, and the values decode to what
// the finding held.
func TestJSONWithControlsStaysValid(t *testing.T) {
	const v = "a\x1b[31m\x7f\u009b\u202e\n\u2028b"
	f := finding.Finding{ID: "x", Title: v, Status: finding.Unknown, Evidence: v, Client: v, Version: v, Detail: v, HostIdentity: v, Fix: v,
		NamedHosts: &finding.NamedHosts{
			Checked:         true,
			Hybrid:          1,
			StayedClassical: 1,
			Classical:       []finding.NamedHost{{Host: v, FirstPreference: v, Reason: v}},
			Summary:         v,
		}}
	var b bytes.Buffer
	if err := Render(&b, []finding.Finding{f}, JSON); err != nil {
		t.Fatal(err)
	}
	if bytes.ContainsRune(b.Bytes(), 0x1b) {
		t.Errorf("raw ESC in JSON: %q", b.String())
	}
	var got []finding.Finding
	if err := json.Unmarshal(b.Bytes(), &got); err != nil || len(got) != 1 || !reflect.DeepEqual(got[0], f) {
		t.Errorf("JSON %q decodes to %+v, %v; want the finding unchanged", b.String(), got, err)
	}
}
