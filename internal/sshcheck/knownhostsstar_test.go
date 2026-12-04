package sshcheck

import (
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
)

// Wildcard and name limits in known_hosts (docs/FACTS.md "known_hosts
// line format"). x/crypto's wildcardMatch (knownhosts.go L78-L107) is a
// backtracking glob: two stars over a long name already cost seconds,
// so a pattern holds at most two "*" and never "**", and the looked-up
// name is bounded (a DNS name is at most 253 bytes, RFC 1035). Past the
// limits the whole file is unknown before connecting.

// TestVerifyKnownHostsStarsIsUnknown: a line with more than two "*" or
// with "**" next to each other makes the file unknown before connecting,
// on a bare pattern and on the host part of a "[X]:port" one.
func TestVerifyKnownHostsStarsIsUnknown(t *testing.T) {
	fx := newKHFixture(t, hybrid)
	ok := "[*]:" + fx.port + " " + fx.key + "\n"
	var cs khCases
	cs.add("STARS", "three stars in a bare pattern", ok+"*a*b*c "+fx.key+"\n", 2)
	cs.add("STARS", "consecutive stars in a bare pattern", ok+"a**b "+fx.key+"\n", 2)
	cs.add("STARS", "consecutive stars in a bracketed host", ok+"[**]:2222 "+fx.key+"\n", 2)
	cs.add("STARS", "three stars in a bracketed host", ok+"[*a*b*c]:2222 "+fx.key+"\n", 2)
	for _, c := range cs {
		wantUnknownBeforeConnect(t, fx, c)
	}
}

// Guards: two stars, the limit, still match, on a bare pattern against
// port 22 and in brackets against another port.
func TestVerifyKnownHostsStarsGuards(t *testing.T) {
	fx := newKHFixture(t, hybrid)
	for _, tc := range []struct {
		name, content, host, port string
	}{
		{"two stars, bare pattern, port 22", "*o* " + fx.key + "\n", "localhost", "22"},
		{"two stars in brackets", "[*os*]:" + fx.port + " " + fx.key + "\n", "localhost", fx.port},
	} {
		c := khCase{content: tc.content}
		r := caseRun(t, fx.s, Client{Hostname: tc.host, Port: tc.port, Kex: []string{hybrid},
			UserKnownHosts: []string{writeCase(t, c)}})
		if r.f.Status != finding.Protected || r.dials != 1 {
			t.Errorf("%s: status %s, dials %d, evidence %q, detail %q; want protected",
				tc.name, r.f.Status, r.dials, r.f.Evidence, r.f.Detail)
		}
	}
}

// TestVerifyKnownHostsLongNameIsUnknown: a looked-up name longer than
// 253 bytes (the DNS limit, RFC 1035) is unknown before connecting; the
// wildcard match cost is not bounded above it. The host name and the
// HostKeyAlias are the looked-up names; the port is not part of them.
func TestVerifyKnownHostsLongNameIsUnknown(t *testing.T) {
	fx := newKHFixture(t, hybrid)
	kh := writeCase(t, khCase{content: "[*]:" + fx.port + " " + fx.key + "\n"})
	long := strings.Repeat("a", 254)
	for _, tc := range []struct {
		name, hostname, alias string
	}{
		{"host name", long, ""},
		{"HostKeyAlias", "localhost", long},
	} {
		c := Client{Hostname: tc.hostname, HostKeyAlias: tc.alias, Port: fx.port,
			Kex: []string{hybrid}, UserKnownHosts: []string{kh}}
		before := fx.s.accepted.Load()
		r := caseRun(t, fx.s, c)
		wantNoConnection(t, tc.name, fx.s, before, r)
		if !strings.Contains(r.f.Evidence, "253") {
			t.Errorf("%s: evidence %q does not give the name limit", tc.name, r.f.Evidence)
		}
	}
}
