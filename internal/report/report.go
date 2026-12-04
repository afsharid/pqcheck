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
	ExitProtected = 0 // every finding is protected
	ExitNotAll    = 1 // some finding is unprotected or unknown, or there is none
	ExitUsage     = 2 // usage error, or the output could not be written
)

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

// ExitCode returns ExitProtected only when there is at least one finding and
// every finding is protected.
func ExitCode(findings []finding.Finding) int {
	if len(findings) == 0 {
		return ExitNotAll
	}
	for _, f := range findings {
		if f.Status != finding.Protected && f.Status != finding.Capable {
			return ExitNotAll
		}
	}
	return ExitProtected
}
