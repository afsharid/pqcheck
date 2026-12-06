// Package report renders findings as text or JSON and maps them to the
// exit code documented in `pqcheck --help`. Every command that prints
// findings goes through this package, so both formats come from one list.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/afsharid/pqcheck/internal/finding"
)

// Exit codes. Keep them in step with the usage text in cmd/pqcheck.
const (
	ExitOK          = 0 // no finding is unprotected and no counted finding is unknown
	ExitUnprotected = 1 // some finding is unprotected; outranks ExitUnknown
	ExitUsage       = 2 // usage error, or the output could not be written
	ExitUnknown     = 4 // none unprotected, but some counted finding is unknown, or there is no finding
)

// AbsentNote is the text line of an absent finding.
const AbsentNote = "not installed; not counted in the exit code"

// Format selects the output encoding.
type Format int

const (
	Text Format = iota
	JSON
)

// Render writes findings to w in the given format.
func Render(w io.Writer, findings []finding.Finding, format Format) error {
	if findings == nil {
		findings = []finding.Finding{}
	}
	if format == JSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(findings)
	}
	var b strings.Builder
	for _, f := range findings {
		fmt.Fprintf(&b, "[%s] %s\n", Escape(string(f.Status)), Escape(f.Title))
		if f.Absent {
			field(&b, "absent", AbsentNote)
		}
		field(&b, "evidence", f.Evidence)
		field(&b, "client", f.Client)
		field(&b, "version", f.Version)
		field(&b, "detail", f.Detail)
		if n := f.NamedHosts; n != nil {
			// An unchecked check names no host: text and JSON then say
			// the same thing — the reason, never a partial list.
			if n.Checked {
				for _, h := range n.Classical {
					fmt.Fprintf(&b, "  host %s: %s (%s)\n", Escape(h.Host), Escape(h.FirstPreference), Escape(h.Reason))
				}
			}
			fmt.Fprintf(&b, "  named hosts: %s\n", Escape(n.Summary))
		}
		field(&b, "identity", f.HostIdentity)
		field(&b, "fix", f.Fix)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func field(b *strings.Builder, name, value string) {
	if value != "" {
		fmt.Fprintf(b, "  %-9s %s\n", name+":", Escape(value))
	}
}

// Escape returns s as text output shows it. Values can hold bytes from the
// network (a certificate name, a server's algorithm list) or from local
// files; a terminal would act on some of them. Escape shows C0 controls,
// DEL, C1 controls, the bidirectional controls U+061C, U+200E, U+200F,
// U+202A to U+202E and U+2066 to U+2069, the separators U+2028 and U+2029,
// the invisible format characters U+200B, U+2060, U+FEFF, U+180E,
// U+FFF9 to U+FFFB and U+E0000 to U+E007F, and each byte that is not UTF-8
// as a visible Go-style escape: \n, \r, \t, \xHH, \uHHHH, \UHHHHHHHH.
// ZWNJ U+200C and ZWJ U+200D stay; scripts and emoji need them. Everything else, the backslash included, is unchanged, so
// a value never starts a line of its own: the line breaks of text output
// come from Render only.
func Escape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case escaped(r) && r > 0xffff:
			fmt.Fprintf(&b, `\U%08x`, r)
		case escaped(r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return b.String()
}

// escaped reports whether Escape shows r, a valid rune at or above U+0080,
// as \uHHHH.
func escaped(r rune) bool {
	switch {
	case r >= 0x80 && r <= 0x9f, // C1 controls
		r == 0x061c, r == 0x200e, r == 0x200f, // ALM, LRM, RLM
		r >= 0x202a && r <= 0x202e, // LRE, RLE, PDF, LRO, RLO
		r >= 0x2066 && r <= 0x2069, // LRI, RLI, FSI, PDI
		r == 0x2028, r == 0x2029,   // line and paragraph separators
		r == 0x200b, r == 0x2060, r == 0xfeff, r == 0x180e, // zero width: ZWSP, WJ, ZWNBSP, MVS
		r >= 0xfff9 && r <= 0xfffb,   // interlinear annotation
		r >= 0xe0000 && r <= 0xe007f: // tag characters
		return true
	}
	return false
}

// ExitCode returns ExitUnprotected when some finding is unprotected, else
// ExitUnknown when some finding is unknown and not absent, or when there is
// no finding at all (nothing was observed), else ExitOK. Protected and
// capable findings and absent items pass.
func ExitCode(findings []finding.Finding) int {
	if len(findings) == 0 {
		return ExitUnknown
	}
	code := ExitOK
	for _, f := range findings {
		switch f.Status {
		case finding.Protected, finding.Capable:
		case finding.Unprotected:
			return ExitUnprotected
		case finding.Unknown:
			if !f.Absent {
				code = ExitUnknown
			}
		default:
			// A status outside the four is a bug; never let it pass.
			code = ExitUnknown
		}
	}
	return code
}
