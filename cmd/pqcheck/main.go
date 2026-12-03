// Command pqcheck audits, fixes and verifies post-quantum protection
// on a personal computer.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/sshcheck"
)

const usage = `pqcheck — post-quantum protection check for personal computers

Usage:
  pqcheck audit [--json]   read-only: report each item as protected, unprotected or unknown
  pqcheck fix [--apply]    show the changes that would protect each item; --apply writes them
  pqcheck verify           open real connections and report the negotiated algorithms

Exit codes: 0 every item protected, 1 some item unprotected or unknown, 2 usage error.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "audit":
		os.Exit(audit(len(os.Args) > 2 && os.Args[2] == "--json"))
	case "fix", "verify":
		fmt.Fprintf(os.Stderr, "pqcheck %s: not implemented yet (see docs/PLAN.md)\n", os.Args[1])
		os.Exit(2)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

func audit(asJSON bool) int {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	findings := []finding.Finding{
		sshcheck.Audit(ctx),
	}

	code := 0
	for _, f := range findings {
		if f.Status != finding.Protected {
			code = 1
		}
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(findings); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		return code
	}
	for _, f := range findings {
		fmt.Printf("[%s] %s\n", f.Status, f.Title)
		if f.Evidence != "" {
			fmt.Printf("  evidence: %s\n", f.Evidence)
		}
		if f.Detail != "" {
			fmt.Printf("  detail:   %s\n", f.Detail)
		}
		if f.Fix != "" {
			fmt.Printf("  fix:      %s\n", f.Fix)
		}
	}
	return code
}
