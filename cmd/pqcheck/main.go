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

	"github.com/afsharid/pqcheck/internal/browsercheck"
	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/report"
	"github.com/afsharid/pqcheck/internal/sshcheck"
	"github.com/afsharid/pqcheck/internal/tlscheck"
)

const usage = `pqcheck — post-quantum protection check for personal computers

Usage:
  pqcheck audit [--json]
      Read-only. Reports each item as protected, unprotected or unknown.
      Writes no file and opens no network connection.
  pqcheck verify ssh [--json] [--ssh <path>] <host>
      Runs one real SSH key exchange with host and reports what was negotiated.
  pqcheck verify tls [--json] <host[:port]>
      Runs one real TLS handshake with host (port 443 by default) and reports
      the key exchange group it negotiated.
  pqcheck fix
      Not implemented yet.

audit ssh: every ssh client found (each one on PATH, plus the usual install
places) gets its own finding with its path. pqcheck reads each client's
default order with ` + "`ssh -G`" + ` for two placeholder host names; it covers hosts
without their own settings. Use verify ssh for a host that has some. It runs
each ssh it finds, PATH included: that client is what it audits. A result
other than unknown needs pqcheck to have scanned every config file that ssh
-v reports reading.

audit browsers: reads the version of each installed browser from files, the
Windows registry, /usr/bin/plutil, /usr/bin/dpkg-query or /usr/bin/rpm,
without starting it. Below the
first version that offers X25519MLKEM768 by default (Chrome and Edge 131,
Firefox 132, Safari on macOS 26) it is unprotected; otherwise unknown,
because a version is not an observation. Open
https://pq.cloudflareresearch.com/ in a browser to see what it negotiates.

verify ssh: reads the order, host name, port and known_hosts files of the
first ssh on PATH (or --ssh <path>) with ` + "`ssh -G <host>`" + `, prints the host and
then "connecting to host:port" before it connects, and makes one connection.
It offers your order minus the algorithms pqcheck cannot run
(sntrup761x25519-sha512, mlkem768nistp256-sha256 and others) and stops right
after the server's host key signature verifies: it sends no user name, key,
password or agent request. A hybrid result is protected only when nothing
pqcheck skipped comes before it and the host key matches your known_hosts.
It connects directly, even when your config sets ProxyJump or ProxyCommand.

verify tls: prints "connecting to host:port", makes one TCP connection and one
TLS handshake with Go's crypto/tls, verifies the certificate against your
system's roots, and closes without sending application data. It offers the
hybrids X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 and the
classical groups x25519, secp256r1, secp384r1 and secp521r1. protected needs
TLS 1.3, a hybrid group and a verified certificate. A classical group or TLS
1.2 is unprotected (unknown if pqcheck's own ClientHello lacked TLS 1.3 or a
hybrid); a certificate or connection failure is unknown. The result covers
that server and the network path, not your browser: browsers use their own
TLS code (see audit). It connects directly, without a proxy. The host is an IP
address or an ASCII DNS name (use the xn-- form of an internationalized name).

ssh -G never runs commands from your config here: a config that needs
"Match exec" gives unknown.

Exit codes: 0 every item protected, 1 some item unprotected or unknown,
2 usage error or output that could not be written.
`

// Checks the commands run. Tests replace them.
var (
	auditChecks = func(ctx context.Context) []finding.Finding {
		fs := sshcheck.Audit(ctx, sshcheck.Options{})
		return append(fs, browsercheck.Audit(ctx, browsercheck.Real())...)
	}
	verifySSH = func(ctx context.Context, host, sshPath string, log io.Writer) finding.Finding {
		return sshcheck.Verifier{Log: log, SSH: sshPath}.Verify(ctx, host)
	}
	verifyTLS = func(ctx context.Context, target string, log io.Writer) finding.Finding {
		return tlscheck.Verifier{Log: log}.Verify(ctx, target)
	}
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// wantsHelp reports whether args ask for help before any "--".
func wantsHelp(args []string) bool {
	for _, a := range args {
		switch a {
		case "--":
			return false
		case "-h", "-help", "--help", "help":
			return true
		}
	}
	return false
}

// run executes one command and returns its exit code.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return report.ExitUsage
	}
	switch args[0] {
	case "audit", "verify", "fix":
		if wantsHelp(args[1:]) {
			fmt.Fprint(stdout, usage)
			return 0
		}
	}
	switch args[0] {
	case "audit":
		return audit(args[1:], stdout, stderr)
	case "verify":
		return verify(args[1:], stdout, stderr)
	case "fix":
		fmt.Fprintln(stderr, "pqcheck fix: not implemented yet (see docs/PLAN.md)")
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
	if len(args) == 0 || (args[0] != "ssh" && args[0] != "tls") {
		fmt.Fprintf(stderr, "pqcheck verify: want \"verify ssh <host>\" or \"verify tls <host[:port]>\"\n\n%s", usage)
		return report.ExitUsage
	}
	if args[0] == "tls" {
		return verifyTLSCmd(args[1:], stdout, stderr)
	}
	fs := newFlagSet("verify ssh", stderr)
	asJSON := fs.Bool("json", false, "print findings as JSON")
	sshPath := fs.String("ssh", "", "ssh client whose configuration to use (default: first ssh on PATH)")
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
	return emit([]finding.Finding{verifySSH(ctx, pos[0], *sshPath, stderr)}, *asJSON, stdout, stderr)
}

func verifyTLSCmd(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("verify tls", stderr)
	asJSON := fs.Bool("json", false, "print findings as JSON")
	pos, err := parse(fs, args)
	if err != nil {
		return parseExit(err)
	}
	if len(pos) != 1 {
		fmt.Fprintln(stderr, "pqcheck verify tls: want exactly one host[:port], for example: pqcheck verify tls example.com")
		return report.ExitUsage
	}
	if _, _, err := tlscheck.ParseTarget(pos[0]); err != nil {
		fmt.Fprintln(stderr, "pqcheck verify tls:", err)
		return report.ExitUsage
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return emit([]finding.Finding{verifyTLS(ctx, pos[0], stderr)}, *asJSON, stdout, stderr)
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
