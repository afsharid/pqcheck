// Command pqcheck audits, fixes and verifies post-quantum protection
// on a personal computer.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/report"
	"github.com/afsharid/pqcheck/internal/sshcheck"
)

const usage = `pqcheck — post-quantum protection check for personal computers

Usage:
  pqcheck audit [--json]             read-only: report each item as protected, unprotected or unknown
  pqcheck fix [--apply]              not implemented yet
  pqcheck verify ssh [--json] <host> run real SSH key exchanges with host and report the negotiated one

audit writes no file and opens no network connection.

verify ssh reads your client's key exchange order, host name and port with
` + "`ssh -G <host>`" + `, then connects once per algorithm it tries, offering one
key exchange per connection in your order. When your order starts with an
algorithm pqcheck cannot run, or with curve25519-sha256, it may make one more
connection offering diffie-hellman-group1-sha1 to read the server's list. Each "connecting to host:port"
line on stderr is printed before that connection opens. pqcheck stops each
connection right after the server's host key signature verifies: it sends no
user name, key, password or agent request, and reads none of them. It
connects directly, even when your config sets ProxyJump or ProxyCommand.
Algorithms pqcheck cannot run (sntrup761x25519-sha512, mlkem768nistp256-sha256
and others) are never reported as protected; confirm those with ssh -v.

Exit codes: 0 every item protected, 1 some item unprotected or unknown, 2 usage error.
`

// Checks the commands run. Tests replace them.
var (
	auditChecks = func(ctx context.Context) []finding.Finding {
		return []finding.Finding{sshcheck.Audit(ctx)}
	}
	verifySSH = func(ctx context.Context, host string, log io.Writer) finding.Finding {
		return sshcheck.Verifier{Log: log}.Verify(ctx, host)
	}
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes one command and returns its exit code.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return report.ExitUsage
	}
	switch args[0] {
	case "audit":
		return audit(args[1:], stdout, stderr)
	case "verify":
		return verify(args[1:], stdout, stderr)
	case "fix":
		fmt.Fprintf(stderr, "pqcheck %s: not implemented yet (see docs/PLAN.md)\n", args[0])
		return report.ExitUsage
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "pqcheck: unknown command %q\n\n%s", args[0], usage)
		return report.ExitUsage
	}
}

func audit(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("audit", stderr)
	asJSON := fs.Bool("json", false, "print findings as JSON")
	pos, err := parse(fs, args)
	if err != nil {
		return parseExit(err)
	}
	if len(pos) != 0 {
		fmt.Fprintf(stderr, "pqcheck audit: unexpected argument %q\n", pos[0])
		return report.ExitUsage
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return emit(auditChecks(ctx), *asJSON, stdout, stderr)
}

func verify(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "ssh" {
		fmt.Fprintf(stderr, "pqcheck verify: want \"verify ssh <host>\"\n\n%s", usage)
		return report.ExitUsage
	}
	fs := newFlagSet("verify ssh", stderr)
	asJSON := fs.Bool("json", false, "print findings as JSON")
	pos, err := parse(fs, args[1:])
	if err != nil {
		return parseExit(err)
	}
	if len(pos) != 1 || pos[0] == "" || strings.HasPrefix(pos[0], "-") {
		fmt.Fprintln(stderr, "pqcheck verify ssh: want exactly one host, for example: pqcheck verify ssh github.com")
		return report.ExitUsage
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return emit([]finding.Finding{verifySSH(ctx, pos[0], stderr)}, *asJSON, stdout, stderr)
}

// emit renders findings and returns the exit code for them.
func emit(findings []finding.Finding, asJSON bool, stdout, stderr io.Writer) int {
	format := report.Text
	if asJSON {
		format = report.JSON
	}
	if err := report.Render(stdout, findings, format); err != nil {
		fmt.Fprintln(stderr, "pqcheck: writing output:", err)
		return report.ExitUsage
	}
	return report.ExitCode(findings)
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("pqcheck "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

// parse accepts flags before, between and after positional arguments and
// returns the positional ones. A "--" ends flag parsing.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		if args[0] == "--" {
			return append(pos, args[1:]...), nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

// parseExit maps a parse error to an exit code: 0 for -h, 2 otherwise.
func parseExit(err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	return report.ExitUsage
}
