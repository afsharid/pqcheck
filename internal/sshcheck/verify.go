package sshcheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/report"
)

const (
	verifyID = "ssh.verify"
	// clientVersion names pqcheck honestly in the server's log.
	clientVersion = "SSH-2.0-pqcheck"
	// hostIdentityNote marks every verify ssh finding: pqcheck measures
	// the key exchange only; it reads no known_hosts file and checks no
	// host key authenticity.
	hostIdentityNote = "not checked; pqcheck reads no known_hosts file and checks no host key authenticity"
	// resolvedHostNote marks every verify ssh finding made after a dial
	// to a host name that is not an IP address: pqcheck's own resolver
	// picked the address the connection went to, and ssh — which follows
	// the system resolver — may reach another one.
	resolvedHostNote = "the host name was resolved with pqcheck's resolver; ssh may reach another address"
)

// libsshCurve25519 is accepted by golang.org/x/crypto/ssh (kex.go line 456 in
// v0.59.0) but not exported. See docs/FACTS.md, "golang.org/x/crypto/ssh".
const libsshCurve25519 = "curve25519-sha256@libssh.org"

// Verifier performs one key exchange with one server.
type Verifier struct {
	// Log receives progress lines; each is written before the step it names.
	Log io.Writer
	// SSH is the client whose configuration is used. Empty means the first
	// ssh on PATH.
	SSH string
	// Options are passed to Resolve.
	Options Options
	// Dial opens the TCP connection. Nil means net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Timeout bounds the connection. Zero means 10 seconds.
	Timeout time.Duration

	// canRun replaces runnable in tests.
	canRun func(string) bool
}

func (v Verifier) runs(name string) bool {
	if v.canRun != nil {
		return v.canRun(name)
	}
	return runnable(name)
}

// runnable reports whether golang.org/x/crypto/ssh can run a key exchange.
func runnable(name string) bool {
	return name == libsshCurve25519 ||
		slices.Contains(ssh.SupportedAlgorithms().KeyExchanges, name) ||
		slices.Contains(ssh.InsecureAlgorithms().KeyExchanges, name)
}

// lookSSH finds the default client. Tests replace it.
var lookSSH = func() (string, error) {
	p, err := exec.LookPath("ssh")
	if err != nil {
		return "", errNoSSH
	}
	return filepath.Abs(p)
}

// errStop aborts the handshake from inside the host key callback.
var errStop = errors.New("pqcheck: key exchange observed, stopping before authentication")

func verifyTitle(host string) string { return "SSH key exchange with " + host }

// Verify reads the client's effective configuration for host with
// `ssh -G` and then runs VerifyClient. Without an ssh client the user's
// order is unknown, so it returns unknown and connects nowhere.
func (v Verifier) Verify(ctx context.Context, host string) finding.Finding {
	f := finding.Finding{ID: verifyID, Title: verifyTitle(host), Status: finding.Unknown, HostIdentity: hostIdentityNote}
	path := v.SSH
	var err error
	if path == "" {
		path, err = lookSSH()
	} else if !isExecutable(path) {
		err = fmt.Errorf("%s is not an executable file", path)
	}
	if err != nil {
		f.Detail = unknownDetail(err) + "; pqcheck needs your client's key exchange order and connected nowhere"
		return f
	}
	f.Client = path
	f.Version, _ = Version(ctx, path)
	// The host, the path and ssh -G's HostName are escaped for the terminal.
	fmt.Fprintf(v.Log, "reading the ssh configuration for %s with %s -G (no SSH connection)\n", report.Escape(host), report.Escape(path))
	c, err := Resolve(ctx, path, host, v.Options)
	if err != nil {
		f.Detail = unknownDetail(err) + "; pqcheck connected nowhere"
		return f
	}
	r := v.VerifyClient(ctx, host, c)
	r.Client, r.Version = f.Client, f.Version
	return r
}

// badHostName says why a host name `ssh -G` printed is not one pqcheck
// connects to: empty, over the 253-byte DNS limit (RFC 1035), holding
// white space, a control, invisible or bidirectional character or a
// non-ASCII byte (anything outside 0x21–0x7e), or a bracket —
// net.JoinHostPort adds the brackets of an IPv6 address itself, so a name
// that already holds one is not a host name. What is left must be a
// canonical dotted IPv4 address, a bare IPv6 address (a zone of
// [A-Za-z0-9._-] stays) or an ASCII DNS name of 1–63-byte labels of
// [A-Za-z0-9_-] that neither start nor end with '-', at most one trailing
// dot, and a last label that is not all digits and does not start with
// 0x — the last rule keeps the inet_aton forms (0177.0.0.1, 127.1,
// 2130706433, 0x7f000001) OpenSSH reads as an IPv4 address while Go's
// dialer asks DNS, which could connect a different machine (RFC 3986
// §3.2.2). Else "".
func badHostName(h string) string {
	switch {
	case h == "":
		return "is empty"
	case len(h) > 253:
		return fmt.Sprintf("is %d bytes; a DNS name is at most 253 (RFC 1035)", len(h))
	}
	for _, r := range h {
		if r <= 0x20 || r >= 0x7f {
			return "holds white space, a control, invisible or bidirectional character, or a non-ASCII byte"
		}
	}
	if strings.ContainsAny(h, "[]") {
		return "holds a bracket"
	}
	if strings.Contains(h, ":") {
		addr, err := netip.ParseAddr(h)
		if err != nil || !addr.Is6() {
			return "is not a bare IPv6 address"
		}
		for _, c := range []byte(addr.Zone()) {
			if !hostLabelByte(c) && c != '.' {
				return fmt.Sprintf("has a zone %q holding a byte outside [A-Za-z0-9._-]", addr.Zone())
			}
		}
		return ""
	}
	if addr, err := netip.ParseAddr(h); err == nil && addr.Is4() {
		return ""
	}
	trimmed := strings.TrimSuffix(h, ".")
	if trimmed == "" {
		return "is a bare dot"
	}
	labels := strings.Split(trimmed, ".")
	last := labels[len(labels)-1]
	if digits(last) {
		return fmt.Sprintf("ends in the all-digit label %q, which OpenSSH may read as a non-canonical IPv4 address while Go's dialer does not", last)
	}
	if len(last) >= 2 && last[0] == '0' && (last[1] == 'x' || last[1] == 'X') {
		return fmt.Sprintf("ends in the hex-form label %q, which OpenSSH may read as a non-canonical IPv4 address while Go's dialer does not", last)
	}
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 {
			return fmt.Sprintf("has a label of %d bytes; a DNS label is 1 to 63 (RFC 1035)", len(l))
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return fmt.Sprintf("has a label %q starting or ending with '-'", l)
		}
		for _, c := range []byte(l) {
			if !hostLabelByte(c) {
				return fmt.Sprintf("has label %q holding a byte outside [A-Za-z0-9_-]", l)
			}
		}
	}
	return ""
}

// hostLabelByte reports whether c is in [A-Za-z0-9_-].
func hostLabelByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

// digits reports whether s is all ASCII digits.
func digits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// VerifyClient makes one connection to the server named by c. It offers
// the client's key exchange order minus what x/crypto cannot run, stops
// after the host key signature verified and before authentication, and
// judges the negotiated algorithm X against the skipped names P that come
// before it in the client's order.
func (v Verifier) VerifyClient(ctx context.Context, host string, c Client) finding.Finding {
	f := finding.Finding{ID: verifyID, Title: verifyTitle(host), Status: finding.Unknown, HostIdentity: hostIdentityNote}
	if len(c.DuplicateKeys) > 0 {
		f.Evidence = fmt.Sprintf("the `ssh -G` output repeats %s, which one client's answer cannot hold", strings.Join(c.DuplicateKeys, ", "))
		f.Detail = f.Evidence + "; pqcheck connected nowhere"
		return f
	}
	if why := badHostName(c.Hostname); why != "" {
		f.Evidence = fmt.Sprintf("the host name %q %s", c.Hostname, why)
		f.Detail = f.Evidence + "; pqcheck dials only a name it would write itself, so it connected nowhere"
		return f
	}
	if c.Port == "" {
		f.Evidence = "the `ssh -G` output had no port value"
		f.Detail = f.Evidence + "; it connected nowhere"
		return f
	}
	port := c.Port
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		why := fmt.Sprintf("the port %q is not a number from 1 to 65535 without a leading zero", port)
		f.Evidence = why
		f.Detail = why + "; it connected nowhere"
		return f
	}
	if c.Proxy != "" {
		f.Evidence = fmt.Sprintf("your config sets %q for this host", c.Proxy)
		f.Detail = f.Evidence + "; it routes the connection through a command or host pqcheck cannot run, so pqcheck connected nowhere"
		return f
	}
	if c.BindAddress != "" && !strings.EqualFold(c.BindAddress, "none") {
		f.Evidence = "your config sets BindAddress for this host"
		f.Detail = f.Evidence + "; ssh connects from that address and pqcheck does not, so pqcheck connected nowhere"
		return f
	}
	if c.BindInterface != "" && !strings.EqualFold(c.BindInterface, "none") {
		f.Evidence = "your config sets BindInterface for this host"
		f.Detail = f.Evidence + "; ssh connects from that interface and pqcheck does not, so pqcheck connected nowhere"
		return f
	}
	hostname := c.Hostname
	addr := net.JoinHostPort(hostname, port)

	var offer []string
	for _, k := range c.Kex {
		if v.runs(k) {
			offer = append(offer, k)
		}
	}
	if len(offer) == 0 {
		f.Detail = "pqcheck cannot run any key exchange your client offers (" + strings.Join(c.Kex, ", ") + "); it connected nowhere"
		return f
	}

	network, ok := dialNetwork(c.AddressFamily)
	if !ok {
		f.Detail = fmt.Sprintf("AddressFamily is %q, which pqcheck does not know; it connected nowhere", c.AddressFamily)
		return f
	}

	var hostKeys []string
	for _, n := range c.HostKeys {
		if offerable(n) {
			hostKeys = append(hostKeys, n)
		}
	}
	if len(c.HostKeys) > 0 && len(hostKeys) == 0 {
		// An empty list would mean the x/crypto default, which this
		// client never offers.
		f.Detail = "pqcheck cannot run any host key algorithm your client offers (HostKeyAlgorithms " + strings.Join(c.HostKeys, ",") + "); it connected nowhere"
		return f
	}

	timeout := v.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dial := v.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}

	fmt.Fprintf(v.Log, "connecting to %s\n", report.Escape(addr))
	raw, err := dial(ctx, network, addr)
	if err != nil {
		f.Detail = fmt.Sprintf("could not connect to %s: %v", addr, err)
		return f
	}
	defer raw.Close()
	// withResolverNote adds the resolver caveat to a detail line when the
	// host name is not an IP address.
	withResolverNote := func(d string) string {
		if !isIPHost(hostname) {
			return d + "; " + resolvedHostNote
		}
		return d
	}
	remote, ok := remoteHostPort(raw)
	if !ok {
		f.Detail = withResolverNote(fmt.Sprintf("connected to %s, but pqcheck could not read the remote IP address and port", addr)) + "; one connection, no authentication was attempted"
		return f
	}
	f.Evidence = "connected to " + remote
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	conn := &sniffConn{Conn: raw}

	var seen ssh.PublicKey
	cfg := &ssh.ClientConfig{
		User:              "pqcheck",
		ClientVersion:     clientVersion,
		Config:            ssh.Config{KeyExchanges: offer},
		HostKeyAlgorithms: hostKeys,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			seen = key
			return errStop
		},
	}
	if sc, _, _, err := ssh.NewClientConn(conn, addr, cfg); err == nil {
		sc.Close() // unreachable: the callback always fails the handshake
	} else if seen == nil {
		var neg *ssh.AlgorithmNegotiationError
		if errors.As(err, &neg) && neg.What == "key exchange" {
			f.Detail = withResolverNote(fmt.Sprintf("the server lists none of the key exchanges pqcheck offered (%s); it lists %s",
				strings.Join(offer, ", "), strings.Join(neg.RequestedAlgorithms, ", ")))
			return f
		}
		f.Detail = withResolverNote(fmt.Sprintf("handshake with %s failed: %v", addr, err))
		return f
	}

	sent := conn.sent.list()
	x := negotiated(sent, conn.received.list())
	idx := slices.Index(c.Kex, x)
	sentIdx := slices.Index(sent, x)
	if x == "" || idx < 0 || sentIdx < 0 {
		f.Detail = withResolverNote("the exchange completed but pqcheck could not tell which algorithm was negotiated, or it is not in your client's order") + "; one connection, no authentication was attempted"
		return f
	}
	var skipped []string
	for _, k := range c.Kex[:idx] {
		if !slices.Contains(sent[:sentIdx], k) {
			skipped = append(skipped, k)
		}
	}

	f.Evidence = "negotiated " + x + "; connected to " + remote
	if len(skipped) > 0 {
		f.Evidence += "; your client prefers " + strings.Join(skipped, ", ") + " before it, which pqcheck cannot offer"
	}
	gssapi := gssapiKEXSet(c.GSSAPIKeyExchange)
	if gssapi {
		f.Evidence += "; your config sets GSSAPIKeyExchange, under which ssh may run a classical gss-* exchange pqcheck cannot offer"
	}
	controlPath := controlPathSet(c.ControlPath)
	if controlPath {
		f.Evidence += "; your config sets ControlPath, under which ssh reuses an existing master connection without a new key exchange"
	}
	f.Status, f.Detail = judge(x, skipped, gssapi, controlPath)
	f.Detail = withResolverNote(f.Detail) + "; one connection, no authentication was attempted"
	return f
}

// remoteHostPort returns the remote address of conn as "ip:port", the
// form a TCP connection's RemoteAddr always reports. ok is false for
// anything else; a finding cannot name the address it connected to
// without it. The port must be a canonical decimal 1–65535, the
// address must not be unspecified (a 4-in-6 mapping of one counts), a
// zone must print as itself under report.Escape — a Windows zone is a
// FriendlyName and can hold spaces and parentheses — and the whole
// string must be the canonical netip form, so a bracketed IPv4 or a
// non-canonical IPv6 spelling is refused.
func remoteHostPort(conn net.Conn) (string, bool) {
	if conn == nil || conn.RemoteAddr() == nil {
		return "", false
	}
	s := conn.RemoteAddr().String()
	h, p, err := net.SplitHostPort(s)
	if err != nil || h == "" || p == "" {
		return "", false
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p {
		return "", false
	}
	ip, err := netip.ParseAddr(h)
	if err != nil || ip.Unmap().WithZone("").IsUnspecified() {
		return "", false
	}
	if z := ip.Zone(); report.Escape(z) != z {
		return "", false
	}
	out := netip.AddrPortFrom(ip, uint16(n)).String()
	if out != s {
		return "", false
	}
	return out, true
}

// isIPHost reports whether h is a literal IP address, so no resolver
// chose it. A zone on an IPv6 address counts.
func isIPHost(h string) bool {
	_, err := netip.ParseAddr(h)
	return err == nil
}

// dialNetwork maps AddressFamily as ssh -G prints it to the network ssh
// connects over: any address family when it is absent or "any", IPv4 only
// for "inet", IPv6 only for "inet6" (ssh_config(5)). ok is false for any
// other value.
func dialNetwork(family string) (network string, ok bool) {
	switch strings.ToLower(family) {
	case "", "any":
		return "tcp", true
	case "inet":
		return "tcp4", true
	case "inet6":
		return "tcp6", true
	}
	return "", false
}

// offerable reports whether x/crypto implements the host key algorithm.
func offerable(n string) bool {
	return slices.Contains(ssh.SupportedAlgorithms().HostKeys, n) || slices.Contains(ssh.InsecureAlgorithms().HostKeys, n)
}

// gssapiKEXSet reports whether the gssapikeyexchange value `ssh -G`
// printed enables the gss-* key exchanges: anything but "no" counts.
func gssapiKEXSet(v string) bool { return v != "" && !strings.EqualFold(v, "no") }

// controlPathSet reports whether the controlpath value `ssh -G` printed
// sets a multiplexing path: anything but "" and "none" counts — pqcheck
// never opens or stats the path itself.
func controlPathSet(v string) bool { return v != "" && !strings.EqualFold(v, "none") }

// judge applies the evidence rule to the negotiated algorithm x, the
// skipped names before it, gssapi (the config enables the gss-* key
// exchanges) and controlPath (the config sets a multiplexing path under
// which ssh may reuse a master connection without a new key exchange).
func judge(x string, skipped []string, gssapi, controlPath bool) (finding.Status, string) {
	if len(skipped) > 0 {
		if KindOf(x) == Classical && !slices.ContainsFunc(skipped, func(s string) bool { return KindOf(s) != Classical }) {
			return finding.Unprotected, "every algorithm your client might negotiate first here is classical"
		}
		return finding.Unknown, "your ssh may negotiate " + strings.Join(skipped, " or ") +
			" instead, which pqcheck cannot run; check with: ssh -v <host> 2>&1 | grep 'kex: algorithm'"
	}
	switch KindOf(x) {
	case Hybrid:
		var why []string
		if gssapi {
			why = append(why, "GSSAPIKeyExchange is set, and ssh may then run a classical gss-* exchange pqcheck does not see")
		}
		if controlPath {
			why = append(why, "ControlPath is set, and with an open ControlMaster session ssh reuses that master connection without a new key exchange; close it with: ssh -O exit <host>")
		}
		if len(why) > 0 {
			return finding.Unknown, "the hybrid exchange completed, but " + strings.Join(why, "; also, ")
		}
		return finding.Protected, "the hybrid exchange completed with the target; the server's host identity was not checked"
	case Classical:
		return finding.Unprotected, "your client's order negotiates a classical exchange with this server"
	}
	return finding.Unknown, x + " is not in pqcheck's key exchange table"
}
