package sshcheck

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/afsharid/pqcheck/internal/finding"
)

// Y2 of round Y. ssh connects over IPv4 only with AddressFamily inet and
// over IPv6 only with inet6 (ssh_config(5)); verify dials the same
// network. A value pqcheck does not know is unknown before connecting.
func TestVerifyAddressFamily(t *testing.T) {
	s := startServer(t, hybrid)
	host, port, _ := net.SplitHostPort(s.addr)
	kh := knownHostsFile(t, s.line())
	for _, tc := range []struct{ line, want string }{
		{"", "tcp"},
		{"addressfamily any\n", "tcp"},
		{"addressfamily inet\n", "tcp4"},
		{"addressfamily inet6\n", "tcp6"},
		{"addressfamily INET\n", "tcp4"},
		{"addressfamily bogus\n", ""},
	} {
		c := ParseG("hostname " + host + "\nport " + port + "\nkexalgorithms " + hybrid + "\n" + tc.line + "userknownhostsfile " + kh + "\n")
		var log bytes.Buffer
		var networks []string
		v := Verifier{Log: &log, Timeout: 5 * time.Second,
			Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				networks = append(networks, network)
				// The test server listens on 127.0.0.1 only.
				return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
			}}
		f := v.VerifyClient(context.Background(), "test-host", c)
		if tc.want == "" {
			if f.Status != finding.Unknown || len(networks) != 0 || strings.Contains(log.String(), "connecting to") ||
				!strings.Contains(f.Detail, "AddressFamily") {
				t.Errorf("%q: status %s, dials %q, detail %q; want unknown naming AddressFamily and no connection",
					tc.line, f.Status, networks, f.Detail)
			}
			continue
		}
		if len(networks) != 1 || networks[0] != tc.want || f.Status != finding.Protected {
			t.Errorf("%q: dialed %q, status %s, detail %q; want one %q dial and protected", tc.line, networks, f.Status, f.Detail, tc.want)
		}
	}
}
