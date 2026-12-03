package sshcheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/afsharid/pqcheck/internal/finding"
)

const verifyID = "ssh.verify"

// libsshCurve25519 is accepted by golang.org/x/crypto/ssh (kex.go line 456 in
// v0.59.0) but not exported. See docs/FACTS.md, "golang.org/x/crypto/ssh".
const libsshCurve25519 = "curve25519-sha256@libssh.org"

// probeKex is offered alone to learn the server's key exchange list when the
// client's order contains names x/crypto cannot run. Servers rarely accept it;
// a rejection carries the server's list.
const probeKex = ssh.InsecureKeyExchangeDH1SHA1

// Verifier performs key exchanges against one server. The zero value is not
// usable; set Log.
type Verifier struct {
	// Log receives one line per connection, written before the connection
	// is dialled.
	Log io.Writer
	// Dial opens the TCP connection. Nil means net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Timeout bounds each connection. Zero means 10 seconds.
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

// errStop aborts the handshake from inside the host key callback.
var errStop = errors.New("pqcheck: key exchange observed, stopping before authentication")

// runnable reports whether golang.org/x/crypto/ssh can run a key exchange.
func runnable(name string) bool {
	return name == libsshCurve25519 ||
		slices.Contains(ssh.SupportedAlgorithms().KeyExchanges, name) ||
		slices.Contains(ssh.InsecureAlgorithms().KeyExchanges, name)
}

type outcome int

const (
	completed   outcome = iota // the exchange finished and the host key signature verified
	serverLacks                // the server's KEXINIT does not list the offered exchange
	failed                     // anything else
)

type attempt struct {
	outcome   outcome
	hostKey   ssh.PublicKey
	serverKex []string
	err       error
}

// try offers exactly one key exchange and stops at the host key callback.
// That callback runs after the exchange completed and the server's signature
// over the exchange hash verified (handshake.go, client()), and before any
// SSH_MSG_USERAUTH_REQUEST is sent, so the server never sees an
// authentication attempt.
func (v Verifier) try(ctx context.Context, addr, kex string, hostKeys []string) attempt {
	fmt.Fprintf(v.Log, "connecting to %s (offering %s)\n", addr, kex)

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
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return attempt{outcome: failed, err: err}
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	var seen ssh.PublicKey
	cfg := &ssh.ClientConfig{
		User:              "pqcheck",
		Config:            ssh.Config{KeyExchanges: []string{kex}},
		HostKeyAlgorithms: hostKeys,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			seen = key
			return errStop
		},
	}
	c, _, _, err := ssh.NewClientConn(conn, addr, cfg)
	if c != nil { // unreachable: the callback always fails the handshake
		c.Close()
	}
	if seen != nil {
		return attempt{outcome: completed, hostKey: seen}
	}
	var neg *ssh.AlgorithmNegotiationError
	if errors.As(err, &neg) && neg.What == "key exchange" {
		return attempt{outcome: serverLacks, serverKex: neg.RequestedAlgorithms, err: err}
	}
	return attempt{outcome: failed, err: err}
}

// Verify reads the local client's effective configuration for host with
// `ssh -G` and then runs VerifyClient. Without an ssh client the user's
// order is unknown, so it returns unknown and connects nowhere.
func (v Verifier) Verify(ctx context.Context, host string) finding.Finding {
	version, _ := Version(ctx)
	c, err := Resolve(ctx, host)
	var f finding.Finding
	if err != nil {
		f = finding.Finding{ID: verifyID, Title: verifyTitle(host), Status: finding.Unknown,
			Detail: unknownDetail(err) + "; pqcheck needs your client's key exchange order and connected nowhere"}
	} else {
		f = v.VerifyClient(ctx, host, c)
	}
	f.Version = version
	return f
}

func verifyTitle(host string) string { return "SSH key exchange with " + host }

// VerifyClient walks the client's key exchange order the way the server's
// choice works (RFC 4253 §7.1: the first client algorithm the server also
// lists) and reports the first one that completes.
func (v Verifier) VerifyClient(ctx context.Context, host string, c Client) finding.Finding {
	port := c.Port
	if port == "" {
		port = "22"
	}
	hostname := c.Hostname
	if hostname == "" {
		hostname = host
	}
	addr := net.JoinHostPort(hostname, port)
	hostKeys := filterHostKeys(c.HostKeys)

	f := finding.Finding{ID: verifyID, Title: verifyTitle(host), Status: finding.Unknown}
	note := "no authentication was attempted"
	if c.Proxy != "" {
		note += fmt.Sprintf("; your config sets %q for this host, but pqcheck connected directly to %s, so the result covers that server and not any jump host", c.Proxy, addr)
	}
	if len(c.Kex) == 0 {
		f.Detail = "your client lists no key exchange for this host"
		return f
	}

	var serverKex []string // nil until a rejection reveals it
	var unsure []string    // names x/crypto cannot run, server support not yet known

	observed := func(kex string, key ssh.PublicKey) finding.Finding {
		f.Evidence = fmt.Sprintf("negotiated %s; host key %s %s", kex, key.Type(), ssh.FingerprintSHA256(key))
		switch KindOf(kex) {
		case Hybrid:
			f.Status = finding.Protected
			f.Detail = "the hybrid exchange completed and the server's signature verified; " + note
		case Classical:
			f.Status = finding.Unprotected
			f.Detail = "the first exchange in your client's order that this server accepts is classical; " + note
		default:
			f.Detail = kex + " completed but is not in pqcheck's key exchange table; " + note
		}
		return f
	}
	computed := func(kex string) finding.Finding {
		f.Evidence = "server lists " + kex + ", the first match in your client's order (computed, not completed)"
		check := fmt.Sprintf("; check with: ssh -v %s 2>&1 | grep 'kex: algorithm'", host)
		switch KindOf(kex) {
		case Classical:
			f.Status = finding.Unprotected
			f.Detail = "your ssh would negotiate a classical exchange that pqcheck cannot run" + check + "; " + note
		default:
			f.Status = finding.Unknown
			f.Detail = "your ssh would negotiate " + kex + ", which pqcheck cannot run, so it did not observe the exchange" + check + "; " + note
		}
		return f
	}
	firstListed := func(names []string) string {
		for _, n := range names {
			if slices.Contains(serverKex, n) {
				return n
			}
		}
		return ""
	}
	failure := func(a attempt) finding.Finding {
		f.Detail = fmt.Sprintf("handshake with %s failed: %v", addr, a.err)
		return f
	}

	for _, kex := range c.Kex {
		if serverKex != nil {
			if !slices.Contains(serverKex, kex) {
				continue
			}
			if !v.runs(kex) {
				return computed(kex)
			}
			a := v.try(ctx, addr, kex, hostKeys)
			if a.outcome != completed {
				return failure(a)
			}
			return observed(kex, a.hostKey)
		}
		if !v.runs(kex) {
			unsure = append(unsure, kex)
			continue
		}
		a := v.try(ctx, addr, kex, hostKeys)
		switch a.outcome {
		case failed:
			return failure(a)
		case serverLacks:
			serverKex = a.serverKex
			if n := firstListed(unsure); n != "" {
				return computed(n)
			}
			unsure = nil
		case completed:
			// x/crypto silently adds the libssh alias when offered
			// curve25519-sha256 alone (common.go SetDefaults), so a
			// completion may stand for either name. The server's list settles it.
			alias := kex == ssh.KeyExchangeCurve25519
			if len(unsure) == 0 && !alias {
				return observed(kex, a.hostKey)
			}
			p := v.try(ctx, addr, probeKex, hostKeys)
			if p.outcome != serverLacks {
				if len(unsure) > 0 {
					f.Detail = fmt.Sprintf("%s completed, but your client prefers %s, which pqcheck cannot run, and the server's list could not be read",
						kex, strings.Join(unsure, ", "))
					return f
				}
				r := observed(kex, a.hostKey)
				r.Evidence += " (or its alias " + libsshCurve25519 + "; both classical)"
				return r
			}
			serverKex = p.serverKex
			if n := firstListed(unsure); n != "" {
				return computed(n)
			}
			unsure = nil
			if slices.Contains(serverKex, kex) {
				return observed(kex, a.hostKey)
			}
			// Only the alias matched; keep walking with the server's list.
		}
	}
	if serverKex == nil {
		f.Detail = "pqcheck cannot run any exchange your client offers (" + strings.Join(unsure, ", ") + "), and the server's list could not be read"
		return f
	}
	f.Detail = "the server lists no key exchange your client offers; ssh would fail to connect"
	return f
}

// filterHostKeys keeps the client's host key order, minus names x/crypto
// does not implement. An empty result means the x/crypto default.
func filterHostKeys(names []string) []string {
	var out []string
	for _, n := range names {
		if slices.Contains(ssh.SupportedAlgorithms().HostKeys, n) || slices.Contains(ssh.InsecureAlgorithms().HostKeys, n) {
			out = append(out, n)
		}
	}
	return out
}
