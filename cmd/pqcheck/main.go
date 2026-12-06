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
	"unicode/utf8"

	"github.com/afsharid/pqcheck/internal/agecheck"
	"github.com/afsharid/pqcheck/internal/browsercheck"
	"github.com/afsharid/pqcheck/internal/diskcheck"
	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/gpgcheck"
	"github.com/afsharid/pqcheck/internal/machine"
	"github.com/afsharid/pqcheck/internal/msgcheck"
	"github.com/afsharid/pqcheck/internal/opensslcheck"
	"github.com/afsharid/pqcheck/internal/report"
	"github.com/afsharid/pqcheck/internal/sshcheck"
	"github.com/afsharid/pqcheck/internal/tlscheck"
	"github.com/afsharid/pqcheck/internal/wgcheck"
)

const usage = `pqcheck — post-quantum protection check for personal computers

Usage:
  pqcheck audit [--json]
      Read-only. Reports each item as protected, capable, unprotected or
      unknown. Writes no file and opens no network connection.
  pqcheck verify ssh [--json] [--ssh <path>] <host>
      Runs one real SSH key exchange with host and reports what was negotiated.
  pqcheck verify tls [--json] <host[:port]>
      Runs one real TLS handshake with host (port 443 by default) and reports
      the key exchange group it negotiated.
  pqcheck fix [--apply | --undo] [--ssh <path>]
      Prints, as a unified diff, the change to your user SSH config that
      puts the hybrid key exchanges first. Writes nothing without --apply.
      --apply backs the file up, writes it and audits again; --undo restores
      the latest backup's content byte for byte and its permission bits.
      After fix --apply --ssh <path>, undo with pqcheck fix --undo --ssh
      <path>. When the clients report more than one home, fix, --apply and
      --undo refuse; run them with --ssh <path> for one client, with HOME
      set to its home. On POSIX, fix, --apply and --undo refuse while
      ~/.ssh or ~/.ssh/pqcheck-backup is writable by group or others; run
      chmod go-w <dir> first.
  pqcheck version
      Prints the pqcheck version, the Go release it was built with and the
      system and architecture. Also --version. Writes no file and opens no
      network connection.
  pqcheck help, or -h, -help or --help anywhere before --, or help right
      after a command (pqcheck verify help), prints this text. Elsewhere
      help is an argument: pqcheck verify ssh help contacts a host named help.

Statuses: protected means pqcheck observed post-quantum protection in use
(a negotiated hybrid group, a key header, or a state that leaves no
classical path). capable means the software can use it, or is set to offer
it, and pqcheck observed no use of it. unprotected means it observed
classical-only protection; unknown means it could observe neither. A
version alone is never protected or capable.

audit ssh: every ssh client found (each one on PATH, plus the usual install
places) gets its own finding with its path. pqcheck reads each client's
default order with ` + "`ssh -G`" + ` for two placeholder host names; it covers hosts
without their own settings. Use verify ssh for a host that has some. It runs
each ssh it finds, PATH included: that client is what it audits. A result
other than unknown needs pqcheck to have scanned every config file that ssh
-v reports reading. A hybrid exchange first in that order is capable, not
protected: it is what the client offers, not what a server chose. verify
ssh proves a host.

audit browsers: reads the version of each installed browser from files, the
Windows registry, /usr/bin/plutil, /usr/bin/dpkg-query or /usr/bin/rpm,
without starting it. Below the
first version that offers X25519MLKEM768 by default (Chrome and Edge 131,
Firefox 132, Safari on macOS 26) it is unprotected; otherwise unknown,
never protected or capable, because a version is not an observation. Open
https://pq.cloudflareresearch.com/ in a browser to see what it negotiates.
Places under the home directory are skipped, and named, when the home is
empty or relative.

audit openssl: runs each openssl on PATH with version, list -kem-algorithms
and list -signature-algorithms. capable when it lists a hybrid ML-KEM
group (X25519MLKEM768 and the like); pure ML-KEM alone is unknown. That
shows what the binary can do, not what a connection uses, so it is never
protected.

audit files: age identities in the files SOPS and passage read by default
(SOPS_AGE_KEY_FILE, <config dir>/sops/age/keys.txt, ~/.passage/identities),
each read whole (up to 1 MiB) into memory and judged by how each line
starts; no line text is kept. Any X25519 identity is
unprotected; protected needs every identity to be AGE-SECRET-KEY-PQ-1 and,
for the defaults under ~, an absolute home directory. age
itself is run only with --version. GnuPG: the first gpg on PATH lists the
public keys of $GNUPGHOME or ~/.gnupg (gpg --no-autostart --lock-never
--trust-model always ... --with-colons --with-keygrip --list-keys; GnuPG
2.2, 2.4 and 2.5 only, and on Windows only --version). A certificate is
your own when private-keys-v1.d has a file named after any keygrip of any
of its keys; every usable encryption key in it then counts, with or
without its own secret key file. No secret key is read. Any own usable
RSA, ElGamal, ECDH or X25519 encryption key is
unprotected; protected needs every one to be ML-KEM hybrid. A key file
name that is a link with no target makes its certificate own but never
allows protected. Possible keyboxd use, an unexpected version line and a
relative home are unknown.

audit vpn: WireGuard, by running the first wg on PATH as exactly ` + "`wg show`" + `
with WG_HIDE_KEYS=always, so keys print as (hidden), and ` + "`wg show interfaces`" + `.
Only interface names and whether each peer has a preshared key are kept.
protected needs at least one peer and a preshared key on every peer; any
peer without one is unprotected. No wg, no interface, no administrator
rights, or an interface listed but not shown is unknown. wg is not run
when this account can write to /var/run/wireguard or /run/wireguard,
where wg deletes stale sockets.

audit disk: whether the system volume is encrypted, and nothing about other
volumes, the cipher or the key: macOS /usr/bin/fdesetup status, Windows
manage-bde -status (needs an administrator, else unknown), Linux
/proc/self/mountinfo and /sys/class/block for a LUKS layer (no program runs).

audit messaging: iMessage (macOS) and Signal Desktop, from version files
and dpkg-query, without starting them. Never protected or capable: a chat's protocol
cannot be seen from outside the app. iMessage below macOS 14.4 is
unprotected; everything else is unknown. Places under the home directory
are skipped when the home is empty or relative.

Each audit finding without an automatic fix links a guide under docs/guides.
verify findings carry no fix and link no guide.

verify ssh: reads the key exchange order, host name, port and host key
algorithms of the first ssh on PATH (or --ssh <path>) with ` + "`ssh -G <host>`" + `, prints
the host and then "connecting to host:port" before it connects, and makes
one connection. The evidence names the address the connection went to, as
ip:port; when the host name is not an IP address the detail notes that
pqcheck's own resolver chose it and that ssh may reach another. It offers
your order minus the algorithms pqcheck cannot
run (sntrup761x25519-sha512, mlkem768nistp256-sha256 and others) and stops
inside the host key callback, after the library verified the server's
signature over the exchange hash and before NEWKEYS and authentication:
it sends no user name, key, password or agent request. A hybrid result is
protected only when nothing pqcheck skipped comes before it. It makes no
claim about known_hosts or host key authenticity; the finding's identity
line says so.
A set ControlPath keeps a hybrid result unknown: with an open
ControlMaster session ssh reuses that connection without a new key
exchange — close it with ssh -O exit <host>.
It connects nowhere when your config sets ProxyJump or ProxyCommand, a
BindAddress or BindInterface, or the host name or port is not one pqcheck
would dial itself.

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

fix: the environment home is HOME, or on Windows USERPROFILE when HOME is
empty; when it is not the home ssh reports, fix shows, writes and restores
nothing and exits 1.
fix changes only the user config each ssh client reports reading
(<home>/.ssh/config) and names only hybrids every found client reading that
file lists; without a common one it changes nothing, and if it cannot tell
the user config of some found client it changes no file. It edits that file
only when every line is blank, a comment, or ` + "`keyword value`" + ` or
` + "`keyword=value`" + ` with an ASCII letter-and-digit keyword, no Host
or Match line holds a quote, a backslash or a byte outside printable ASCII
and TAB, no Match line holds ` + "`=`" + `, and no non-comment line holds
an ASCII control byte; any other line form ssh accepts
— a leading ` + "`=`" + `, a quoted keyword, ` + "`=`" + ` inside a Host
value, a bare carriage return or a NUL byte — makes fix write nothing and
print the line to add by hand. Their order: as in
the built-in default of the first unprotected client (` + "`ssh -F none -G`" + `,
which reads no config), then pqcheck's table order; ssh -Q kex order is not
used. --apply refuses a symlinked or junctioned .ssh or config, a file under
a system ssh directory, on POSIX one you do not own, and on Windows a home in
a system directory that is not your profile or whose form pqcheck cannot
place (a device or volume path, C:x). It keeps a backup with the same
permission bits in .ssh/pqcheck-backup and checks the file again right
before it replaces it (still the file it read, with the same content), which narrows the window for a concurrent edit but
does not close it. It writes a complete temporary file first, then renames
it over the config on POSIX, or replaces the config with ReplaceFileW on
Windows, which keeps its DACL; if ReplaceFileW fails, the file is not
written (exit 1, or 3 when pqcheck could not put the old file back at its
name). A Windows config with the read-only attribute is not written. It rolls back unless every such client then reads the file and reports capable.
After writing, --apply names each checked host that keeps its own
classical order and prints how many named hosts it checked — literal Host
patterns and host/originalhost Match arguments, at most 32, negated names
first — split into hybrid and stayed-classical, plus what it did not
check: hosts in Include files, wildcard patterns, and names past the
32-host limit. When nothing is written because every client is already
capable, the same check runs on the file as it stands; a file pqcheck
would refuse to edit reports its named hosts unchecked instead.
Its goal is capable: ssh set to offer a hybrid exchange first. To prove what
a host negotiates, run pqcheck verify ssh <host>.
--undo restores the content byte for byte and the permission bits, not ACLs
or extended attributes, and on POSIX not the file's group. It leaves
untouched a file whose content changed
since --apply, or that was replaced after --undo read it; a file swapped in
between with the bytes --apply wrote is not told apart. A file that already
has its content from before --apply, or that --apply created and is gone,
is already undone (exit 0); a changed file that is gone is not created
again. The undo records prove which of them is the newest: each names the
one before it. An undo record pqcheck cannot use is named and kept; the
one before it is tried only when that record's own backup holds the bytes
the file has now, which shows its --apply stopped before changing the file.
When that backup is missing or differs, or the records do not prove their
order, --undo stops there: it changes nothing and suggests no backup to
copy, since an older record would skip an --apply pqcheck cannot account
for. A refusal names the backup to copy by hand only when a usable one
exists.
It checks the directories before it reads the undo record and restores only
the file it checked. With --ssh it looks only in the home that client
reports; if it reports none, --undo restores nothing and exits 1 (run it
without --ssh, which looks in each client's home, and in your account's
home only when no client reports one).
Only SSH is changed; other items have no automatic fix. fix opens no network
connection.
fix --apply prints its result only after the file is final. From its first
backup until the clients confirmed the change or it was rolled back,
SIGINT, SIGTERM and SIGHUP (Windows: Ctrl-C, Ctrl-Break, and closing the
console as SIGTERM) roll the write back, stop before any further file and
exit 1, or 3 if the rollback failed; a second signal does not stop the
rollback.
fix exit codes: 0 done or nothing to change, 1 some config not changed,
refused or rolled back, or no backup or no usable undo record to undo, 2
usage error or output that could not be written, 3 a file operation failed
part way (the message names the file). Output that could not be written turns 0 into 2; 1 and 3 stay.
After a signal, 1 means the write was rolled back and 3 that the rollback
failed. A closed stdout is output that could not be written, for every
command; it does not end pqcheck with SIGPIPE.

pqcheck scans your ssh config for "Match exec" before ssh -G runs and
refuses it (unknown). Windows' own OpenSSH ignores the SHELL guard, so a
"Match exec" in a file the scan had not listed may run once there before
pqcheck reports unknown (README, "How pqcheck runs your ssh").

Exit codes of audit and verify: 0 no item unprotected and no counted item
unknown, 1 some item unprotected (1 outranks 4), 4 no item unprotected but
some counted item unknown, or no item at all, 2 usage error or output that
could not be written. An item audit observed as not installed (no ssh
client, no openssl, age, gpg or wg, no Signal, no Messages.app) is unknown,
marked absent ("absent": true in --json), and not counted. The disk checks,
the browser check and verify never mark an item absent.
`

// namedHostsTimeout is the budget of audit's named-host check alone: it
// runs after every other check, on its own context, and the shared
// context the other checks run under keeps its own budget.
var namedHostsTimeout = 30 * time.Second

// Checks the commands run. Tests replace them.
var (
	auditChecks = func(ctx context.Context) []finding.Finding {
		fs, finishSSH := auditSSHStart(ctx)
		// The named-host check waits for every other audit and then
		// runs on its own context with its own budget; the shared ctx
		// keeps its deadline for the default audit and these checks.
		others := auditOthers(ctx)
		namedCtx, namedCancel := context.WithTimeout(context.Background(), namedHostsTimeout)
		defer namedCancel()
		finishSSH(namedCtx)
		// fs must not grow before finishSSH ran: the named-host check
		// writes the ssh findings in place, and a reallocated fs would
		// keep the copies made before the write.
		return append(fs, others...)
	}
	auditSSHStart = func(ctx context.Context) ([]finding.Finding, func(context.Context)) {
		return sshcheck.AuditStart(ctx, sshcheck.Options{})
	}
	auditOthers = func(ctx context.Context) []finding.Finding {
		var fs []finding.Finding
		fs = append(fs, browsercheck.Audit(ctx, browsercheck.Real())...)
		m := machine.Real()
		fs = append(fs, opensslcheck.Audit(ctx, m)...)
		fs = append(fs, agecheck.Audit(ctx, m)...)
		fs = append(fs, gpgcheck.Audit(ctx, m)...)
		fs = append(fs, wgcheck.Audit(ctx, m)...)
		fs = append(fs, diskcheck.Audit(ctx, m)...)
		return append(fs, msgcheck.Audit(ctx, m)...)
	}
	verifySSH = func(ctx context.Context, host, sshPath string, log io.Writer) finding.Finding {
		return sshcheck.Verifier{Log: log, SSH: sshPath}.Verify(ctx, host)
	}
	verifyTLS = func(ctx context.Context, target string, log io.Writer) finding.Finding {
		return tlscheck.Verifier{Log: log}.Verify(ctx, target)
	}
	newFixer = func(sshPath string, out io.Writer) fixer {
		return sshcheck.Fixer{SSH: sshPath, Out: out}
	}
)

// fixer is what the fix command drives. Tests replace it.
type fixer interface {
	Show(context.Context) int
	Apply(context.Context) int
	Undo(context.Context) int
}

func fix(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("fix", stderr)
	apply := fs.Bool("apply", false, "back up, write the change, then audit again")
	undo := fs.Bool("undo", false, "restore the latest backup")
	sshPath := fs.String("ssh", "", "change only the user config this ssh client reads")
	pos, err := parse(fs, args)
	if err != nil {
		return parseExit(err)
	}
	if len(pos) != 0 {
		fmt.Fprintf(stderr, "pqcheck fix: unexpected argument %q\n", pos[0])
		return report.ExitUsage
	}
	if *apply && *undo {
		fmt.Fprintln(stderr, "pqcheck fix: --apply and --undo exclude each other")
		return report.ExitUsage
	}
	ow := &errWriter{w: stdout}
	fx := newFixer(*sshPath, ow)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var code int
	switch {
	case *apply:
		code = fx.Apply(ctx)
	case *undo:
		code = fx.Undo(ctx)
	default:
		code = fx.Show(ctx)
	}
	if ow.err != nil {
		writeFailed(stderr, ow.err)
		if code == 0 {
			return report.ExitUsage
		}
	}
	return code
}

// errWriter keeps the first write error.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return len(p), nil
	}
	n, err := e.w.Write(p)
	e.err = err
	return n, err
}

func main() {
	catchSIGPIPE()
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// wantsHelp reports whether args, the arguments after a command, ask for
// help: "help" as the first of them, or -h, -help or --help anywhere
// before "--". Elsewhere "help" is an argument, such as the host of
// verify ssh or verify tls.
func wantsHelp(args []string) bool {
	if len(args) > 0 && args[0] == "help" {
		return true
	}
	for _, a := range args {
		switch a {
		case "--":
			return false
		case "-h", "-help", "--help":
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
	case "audit", "verify", "fix", "version":
		// "verify help" asks for help; "verify ssh help" names a host.
		if wantsHelp(args[1:]) {
			return printUsage(stdout, stderr)
		}
	}
	switch args[0] {
	case "audit":
		return audit(args[1:], stdout, stderr)
	case "verify":
		return verify(args[1:], stdout, stderr)
	case "fix":
		return fix(args[1:], stdout, stderr)
	case "version", "-version", "--version":
		return printVersion(args[1:], stdout, stderr)
	case "help", "-h", "-help", "--help":
		return printUsage(stdout, stderr)
	default:
		fmt.Fprintf(stderr, "pqcheck: unknown command %q\n\n%s", args[0], usage)
		return report.ExitUsage
	}
}

// printUsage prints the help on stdout: 0, or 2 when it could not be written.
func printUsage(stdout, stderr io.Writer) int {
	if _, err := fmt.Fprint(stdout, usage); err != nil {
		writeFailed(stderr, err)
		return report.ExitUsage
	}
	return 0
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
		// net.SplitHostPort names the argument as it is.
		fmt.Fprintln(stderr, "pqcheck verify tls:", report.Escape(err.Error()))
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
		writeFailed(stderr, err)
		return report.ExitUsage
	}
	return report.ExitCode(findings)
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("pqcheck "+name, flag.ContinueOnError)
	// The flag package writes an unknown flag's name as it is.
	fs.SetOutput(&escWriter{w: stderr})
	return fs
}

// escWriter passes what is written through report.Escape, keeping the
// newlines and TABs of the flag package's usage text. A character split
// across two writes stays whole: an incomplete UTF-8 sequence at the end
// of a write (one to three bytes) is held back and written with the next
// write. flush writes a held tail; parse calls it when fs.Parse returns,
// the last point at which the flag package writes.
type escWriter struct {
	w    io.Writer
	tail []byte
}

func (e *escWriter) Write(p []byte) (int, error) {
	b := append(append([]byte(nil), e.tail...), p...)
	keep := incompleteTail(b)
	if err := e.put(b[:len(b)-keep]); err != nil {
		return 0, err
	}
	e.tail = b[len(b)-keep:]
	return len(p), nil
}

// flush writes a held tail; Escape shows its bytes as \xHH.
func (e *escWriter) flush() error {
	if len(e.tail) == 0 {
		return nil
	}
	if err := e.put(e.tail); err != nil {
		return err
	}
	e.tail = nil
	return nil
}

func (e *escWriter) put(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	lines := strings.Split(string(b), "\n")
	for i, l := range lines {
		cells := strings.Split(l, "\t")
		for j, c := range cells {
			cells[j] = report.Escape(c)
		}
		lines[i] = strings.Join(cells, "\t")
	}
	_, err := io.WriteString(e.w, strings.Join(lines, "\n"))
	return err
}

// incompleteTail returns the length of the UTF-8 sequence that starts in
// the last three bytes of b and needs more bytes, or 0. A sequence that
// cannot become valid is not held: Escape shows it at once.
func incompleteTail(b []byte) int {
	for i := len(b) - 1; i >= 0 && i >= len(b)-utf8.UTFMax+1; i-- {
		if utf8.RuneStart(b[i]) {
			if utf8.FullRune(b[i:]) {
				return 0
			}
			return len(b) - i
		}
	}
	return 0
}

// writeFailed reports an output write error, escaped: it can name a path.
func writeFailed(stderr io.Writer, err error) {
	fmt.Fprintln(stderr, "pqcheck: writing output:", report.Escape(err.Error()))
}

// parse accepts flags before, between and after positional arguments and
// returns the positional ones. A "--" ends flag parsing.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		err := fs.Parse(args)
		if e, ok := fs.Output().(*escWriter); ok {
			_ = e.flush()
		}
		if err != nil {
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
