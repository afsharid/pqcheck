package tlscheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/afsharid/pqcheck/internal/finding"
)

const (
	verifyID    = "tls.verify"
	defaultPort = "443"
	// largeHelloHint is added when the connection drops during the
	// handshake. Source: Apple 122756, see docs/FACTS.md.
	largeHelloHint = "some older servers and middleboxes may fail to read a large post-quantum ClientHello and drop the connection " +
		"(Apple, https://support.apple.com/en-us/122756)"
	scopeNote = "the handshake was made by pqcheck's own TLS stack (Go crypto/tls), not by your browser or any other program; " +
		"the result describes this server and the network path to it; pqcheck connected directly (no proxy) and sent no application data"
)

// ParseTarget splits "host[:port]" and rejects anything that is not a
// plain host name or IP address with an optional port. Port 443 is the
// default; an IPv6 address with a port needs brackets, as in "[::1]:443".
func ParseTarget(arg string) (host, port string, err error) {
	bad := func(why string) (string, string, error) {
		return "", "", fmt.Errorf("%q is not host[:port]: %s", arg, why)
	}
	switch {
	case arg == "":
		return bad("empty")
	case strings.HasPrefix(arg, "-"):
		return bad("starts with '-'")
	case strings.Contains(arg, "/"):
		return bad("contains '/' (give a host name, not a URL)")
	case strings.IndexFunc(arg, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0:
		return bad("contains a space or control character")
	}
	host, port = arg, defaultPort
	switch {
	case strings.HasPrefix(arg, "["):
		h, p, e := net.SplitHostPort(arg)
		if e != nil {
			if !strings.HasSuffix(arg, "]") {
				return bad(e.Error())
			}
			h, p = arg[1:len(arg)-1], defaultPort
		}
		if net.ParseIP(h) == nil || !strings.Contains(h, ":") {
			return bad("brackets hold no IPv6 address")
		}
		host, port = h, p
	case strings.Count(arg, ":") == 1:
		h, p, e := net.SplitHostPort(arg)
		if e != nil {
			return bad(e.Error())
		}
		host, port = h, p
	case strings.Count(arg, ":") > 1:
		if net.ParseIP(arg) == nil {
			return bad("an IPv6 address with a port needs brackets, as in [::1]:443")
		}
	}
	if host == "" {
		return bad("no host")
	}
	if net.ParseIP(host) == nil && !dnsName(host) {
		return bad("the host must be an IP address or a DNS name of ASCII letters, digits, '-' and '.' " +
			"(write an internationalized name in its xn-- form)")
	}
	if n, e := strconv.Atoi(port); e != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return bad("port must be a number from 1 to 65535")
	}
	return host, port, nil
}

// dnsName reports whether h is a DNS host name: dot-separated labels of
// 1 to 63 ASCII letters, digits and hyphens, not starting or ending with a
// hyphen, at most 253 characters, with an optional trailing dot. Non-ASCII
// names are refused; pqcheck does not convert them (that would need a new
// dependency) and asks for the xn-- form instead.
func dnsName(h string) bool {
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// Verifier performs one TLS handshake with one server.
type Verifier struct {
	// Log receives progress lines; each is written before the step it names.
	Log io.Writer
	// Timeout bounds the connection and handshake. Zero means 10 seconds.
	Timeout time.Duration

	// roots replaces the system roots in tests. Nil means the system pool.
	roots *x509.CertPool
	// curves replaces the offered groups in tests. Nil means tlsGroupTable.
	curves []tls.CurveID
}

func title(target string) string { return "TLS key exchange with " + target }

// Verify connects to target ("host[:port]") once and reports the
// negotiated group. The caller has validated target with ParseTarget.
func (v Verifier) Verify(ctx context.Context, target string) finding.Finding {
	f := finding.Finding{ID: verifyID, Title: title(target), Status: finding.Unknown}
	host, port, err := ParseTarget(target)
	if err != nil {
		f.Detail = err.Error() + "; pqcheck connected nowhere"
		return f
	}
	addr := net.JoinHostPort(host, port)
	notes := []string{scopeNote}
	if d := godebugNote(os.Getenv("GODEBUG")); d != "" {
		notes = append(notes, d)
	}

	timeout := v.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// addr needs no escaping: ParseTarget passes only an IP address or an
	// ASCII DNS name and a decimal port.
	fmt.Fprintf(v.Log, "connecting to %s\n", addr)
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		f.Detail = fmt.Sprintf("could not connect to %s: %v; no handshake took place", addr, err)
		return f
	}
	defer raw.Close()
	conn := &helloConn{Conn: raw}
	curves := v.curves
	if curves == nil {
		curves = offered()
	}
	cfg := &tls.Config{
		ServerName:       host,
		RootCAs:          v.roots,
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: curves,
	}
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		f.Detail = join(append([]string{handshakeDetail(addr, err)}, notes...))
		return f
	}
	st := tc.ConnectionState()
	// Close sends close_notify only; no application data was written.
	_ = tc.Close()

	f.Evidence = fmt.Sprintf("negotiated %s, %s; certificate verified for %s", groupNameFor(st), tls.VersionName(st.Version), host)
	var why string
	f.Status, why = judge(st.Version, st.CurveID, conn.hello())
	f.Detail = join(append([]string{why}, notes...))
	return f
}

func groupNameFor(st tls.ConnectionState) string {
	if st.CurveID == 0 {
		return "no key exchange group (RSA key exchange)"
	}
	return groupName(st.CurveID)
}

// judge applies the evidence rule to a completed, certificate-verified
// handshake: the negotiated version and group, and what pqcheck's own
// ClientHello offered (nil when it could not be read).
func judge(version uint16, id tls.CurveID, h *hello) (finding.Status, string) {
	// missing lists what a classical verdict needs pqcheck to have offered:
	// TLS 1.3 and every hybrid group in its table.
	missing := func() []string {
		var m []string
		if h == nil {
			return []string{"a ClientHello pqcheck could read"}
		}
		if !h.offersVersion(tls.VersionTLS13) {
			m = append(m, "TLS 1.3")
		}
		for _, g := range tlsGroupTable {
			if g.Kind == Hybrid && !h.offersGroup(g.ID) {
				m = append(m, g.Name)
			}
		}
		return m
	}
	if version != tls.VersionTLS13 {
		if m := missing(); len(m) > 0 {
			return finding.Unknown, "the server chose " + tls.VersionName(version) + ", but pqcheck's ClientHello lacked " +
				strings.Join(m, ", ") + ", so the server may support a hybrid group it could not choose"
		}
		return finding.Unprotected, "the server chose " + tls.VersionName(version) +
			" although pqcheck offered TLS 1.3 and every hybrid group in its table; hybrid groups exist only in TLS 1.3 (RFC 10024)"
	}
	switch KindOf(id) {
	case Hybrid:
		if h != nil && !h.offersGroup(id) {
			return finding.Unknown, "the negotiated group is not one pqcheck's ClientHello offered"
		}
		return finding.Protected, "the server chose a hybrid post-quantum group"
	case Classical:
		if m := missing(); len(m) > 0 {
			return finding.Unknown, "pqcheck's ClientHello lacked " + strings.Join(m, ", ") +
				", so the server may support a hybrid group it could not choose"
		}
		return finding.Unprotected, "the server chose a classical group although pqcheck offered every hybrid group in its table"
	}
	return finding.Unknown, groupName(id) + " is not in pqcheck's TLS group table"
}

// handshakeDetail explains a failed handshake. It makes no claim about the
// key exchange group.
func handshakeDetail(addr string, err error) string {
	var cv *tls.CertificateVerificationError
	if errors.As(err, &cv) {
		return fmt.Sprintf("the server's certificate could not be verified (%v); pqcheck makes no claim about its key exchange", cv.Err)
	}
	msg := fmt.Sprintf("handshake with %s failed: %v", addr, err)
	if dropped(err, runtime.GOOS) {
		msg += "; " + largeHelloHint
	}
	return msg
}

// Winsock error numbers (types_windows.go in Go's syscall package). On
// Windows, syscall.ECONNRESET is a Go-invented value (APPLICATION_ERROR +
// n in zerrors_windows.go), so a socket's WSAECONNRESET does not match it.
const (
	wsaeConnAborted syscall.Errno = 10053
	wsaeConnReset   syscall.Errno = 10054
)

// dropped reports whether err means the connection ended under the
// handshake: end of stream, a reset or abort, or a timeout. It compares
// error numbers, never message text, which Windows localizes. goos selects
// the numbering; tests pass "windows" on every system.
func dropped(err error, goos string) bool {
	var ne net.Error
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return true
	}
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	if goos == "windows" {
		return errno == wsaeConnReset || errno == wsaeConnAborted
	}
	return errno == syscall.ECONNRESET || errno == syscall.ECONNABORTED || errno == syscall.EPIPE
}

// godebugNote reports GODEBUG settings that remove hybrid groups. The
// last setting of a key wins, as in the Go runtime.
func godebugNote(env string) string {
	vals := map[string]string{}
	for _, kv := range strings.Split(env, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if ok {
			vals[k] = v
		}
	}
	var set []string
	for _, k := range []string{"tlsmlkem", "tlssecpmlkem"} {
		if vals[k] == "0" {
			set = append(set, k+"=0")
		}
	}
	if len(set) == 0 {
		return ""
	}
	return "GODEBUG sets " + strings.Join(set, ", ") + ", which removes hybrid groups from the ClientHello under Go 1.26; " +
		"pqcheck reads what it actually offered and reports a classical result as unknown when a hybrid was missing"
}

func join(parts []string) string { return strings.Join(parts, "; ") }
