// Package report renders findings as text or JSON and maps them to the
// exit code documented in `pqcheck --help`. Every command that prints
// findings goes through this package, so both formats come from one list.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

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
		fmt.Fprintf(&b, "[%s] %s\n", f.Status, f.Title)
		if f.Absent {
			field(&b, "absent", AbsentNote)
		}
		field(&b, "evidence", f.Evidence)
		field(&b, "client", f.Client)
		field(&b, "version", f.Version)
		field(&b, "detail", f.Detail)
		field(&b, "fix", f.Fix)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func field(b *strings.Builder, name, value string) {
	if value != "" {
		fmt.Fprintf(b, "  %-9s %s\n", name+":", value)
	}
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
