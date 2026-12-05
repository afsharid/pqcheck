package sshcheck

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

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

// The match listens to the verifier's time limit: an artificially slow
// callback is cut when ctx runs out and the result is unknown, never
// protected. The callback waits on stop, closed by the test.
func TestKnownHostsMatchListensToTimeout(t *testing.T) {
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	kh := knownHosts{name: "[localhost]:22",
		cb: func(string, net.Addr, ssh.PublicKey) error { <-stop; return nil }}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, slow := kh.knownTypes(ctx); !slow {
		t.Error("knownTypes did not report the slow match")
	}
	if hc := kh.check(ctx, &net.TCPAddr{}, newEd25519(t).PublicKey()); hc.state != khUnchecked ||
		!strings.Contains(hc.note, "did not finish") {
		t.Errorf("check: state %v, note %q; want khUnchecked naming the time limit", hc.state, hc.note)
	}
}

// The same cut end to end: a verifier whose time is already gone gets
// unknown with no connection and the reason in the evidence.
func TestVerifyKnownHostsMatchOutOfTime(t *testing.T) {
	fx := newKHFixture(t, hybrid)
	kh := writeCase(t, khCase{content: "[*]:" + fx.port + " " + fx.key + "\n"})
	c := Client{Hostname: "localhost", Port: fx.port, Kex: []string{hybrid}, UserKnownHosts: []string{kh}}
	v := Verifier{Timeout: time.Nanosecond,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, fx.s.addr)
		}}
	f := v.VerifyClient(context.Background(), "test-host", c)
	if f.Status != finding.Unknown || fx.s.accepted.Load() != 0 ||
		!strings.Contains(f.Evidence, "did not finish") || !strings.HasSuffix(f.Detail, "; it connected nowhere") {
		t.Errorf("status %s, accepted %d, evidence %q, detail %q; want unknown, no connection, the time limit named",
			f.Status, fx.s.accepted.Load(), f.Evidence, f.Detail)
	}
}

// The bound counts across the files of the lists together: files under
// khMaxFile bytes each but over it in all are unknown before connecting.
// The two files reach the lists three ways:
//   - one file in each list: a single-element list is read as written on
//     every system;
//   - the proven default pair "P P2" of one list, in a home with a
//     space: read as two files on every system;
//   - two explicit paths in one list: read as two files on POSIX, where
//     the joined candidate names no file. On Windows the join holds the
//     second drive letter's ":" and cannot be Lstat'd, so the list is
//     unknown before connecting, with the reason in the evidence.
func TestVerifyKnownHostsTotalBoundIsUnknown(t *testing.T) {
	fx := newKHFixture(t, hybrid)
	pad := strings.Repeat("# "+strings.Repeat("x", 90)+"\n", 60) // ~5.5 KiB
	line := "[localhost]:" + fx.port + " " + fx.key + "\n"
	content := []byte(pad + line)
	var files []string
	for i := 0; i < 2; i++ {
		kh := filepath.Join(t.TempDir(), "known_hosts")
		if err := os.WriteFile(kh, content, 0o600); err != nil {
			t.Fatal(err)
		}
		files = append(files, kh)
	}
	wantBound := func(name string, c Client) {
		t.Helper()
		before := fx.s.accepted.Load()
		r := caseRun(t, fx.s, c)
		wantNoConnection(t, name, fx.s, before, r)
		if !strings.Contains(r.f.Evidence, strconv.Itoa(khMaxFile)) {
			t.Errorf("%s: evidence %q does not give the bound", name, r.f.Evidence)
		}
	}

	// One file in each list.
	wantBound("a file in the user list and one in the global list",
		Client{Hostname: "localhost", Port: fx.port, Kex: []string{hybrid},
			UserKnownHosts: []string{files[0]}, GlobalKnownHosts: []string{files[1]}})

	// The proven default pair of the user list, in a home with a space.
	kh := filepath.Join(t.TempDir(), "Jane Doe", ".ssh", "known_hosts")
	mkfile(t, kh, content)
	mkfile(t, kh+"2", content)
	wantBound("the default pair of the user list",
		Client{Hostname: "localhost", Port: fx.port, Kex: []string{hybrid},
			UserKnownHosts: []string{filepath.ToSlash(kh), filepath.ToSlash(kh) + "2"},
			khProven:       [2]bool{true}})

	// Two explicit paths in one list.
	c := Client{Hostname: "localhost", Port: fx.port, Kex: []string{hybrid}, UserKnownHosts: files}
	before := fx.s.accepted.Load()
	r := caseRun(t, fx.s, c)
	wantNoConnection(t, "two explicit paths in one list", fx.s, before, r)
	if runtime.GOOS == "windows" {
		// The joined candidate cannot be Lstat'd on Windows: the list is
		// unknown before connecting, with the reason in the evidence.
		if r.f.Evidence == "" {
			t.Error("evidence is empty; want the reason the list could not be used")
		}
		return
	}
	if !strings.Contains(r.f.Evidence, strconv.Itoa(khMaxFile)) {
		t.Errorf("two explicit paths in one list: evidence %q does not give the bound", r.f.Evidence)
	}
}

// A context already canceled leaves the check unknown with no
// connection; the match's cut must not be swallowed into a dial.
func TestVerifyKnownHostsCanceledContextIsUnknown(t *testing.T) {
	fx := newKHFixture(t, hybrid)
	kh := writeCase(t, khCase{content: "[*]:" + fx.port + " " + fx.key + "\n"})
	c := Client{Hostname: "localhost", Port: fx.port, Kex: []string{hybrid}, UserKnownHosts: []string{kh}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	before := fx.s.accepted.Load()
	var log bytes.Buffer
	dials := 0
	v := Verifier{Log: &log, Timeout: 5 * time.Second,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dials++
			return (&net.Dialer{}).DialContext(ctx, network, fx.s.addr)
		}}
	f := v.VerifyClient(ctx, "test-host", c)
	if f.Status != finding.Unknown || dials != 0 || fx.s.accepted.Load() != before {
		t.Errorf("a canceled context: status %s, dials %d, detail %q; want unknown and no connection",
			f.Status, dials, f.Detail)
	}
}

// A canceled context starts no match goroutine at all, and a match cut
// by the deadline keeps running detached only inside the bound the
// worst-case measurement holds.
func TestKnownHostsCutCallLeavesNoGoroutine(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	started := make(chan struct{})
	release := make(chan struct{})
	if err := khCall(ctx, func() error { close(started); <-release; return nil }); !errors.Is(err, context.Canceled) {
		t.Errorf("khCall on a canceled context: %v, want context.Canceled", err)
	}
	select {
	case <-started:
		close(release)
		t.Error("the callback ran on a canceled context")
	case <-time.After(200 * time.Millisecond):
	}

	// The worst-case file and name at the bounds, cut early; the detached
	// match ends inside the bound (measured 1.4 s under -race).
	key := strings.TrimPrefix(knownhosts.Line([]string{"x"}, newEd25519(t).PublicKey()), "x ")
	pat := "*a*" + strings.Repeat("a", khMaxPattern-4) + "b"
	var pats []string
	for len(strings.Join(append(pats, pat), ",")) < khMaxLine-len(key)-2 {
		pats = append(pats, pat)
	}
	line := strings.Join(pats, ",") + " " + key + "\n"
	var b strings.Builder
	for b.Len()+len(line) <= khMaxFile {
		b.WriteString(line)
	}
	khfile := writeCase(t, khCase{content: b.String()})
	name := strings.Repeat("a", khMaxName)
	kh := loadKnownHosts(Client{UserKnownHosts: []string{khfile}}, name, "22")
	if kh.fail != "" {
		t.Fatalf("the bounded file must load: %s", kh.fail)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel2()
	if _, slow := kh.knownTypes(ctx2); !slow {
		t.Error("the worst-case match was not cut by the deadline")
	}
	for until := time.Now().Add(8 * time.Second); time.Now().Before(until); {
		buf := make([]byte, 1<<20)
		n := runtime.Stack(buf, true)
		if !bytes.Contains(buf[:n], []byte("khCall")) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("the match cut by the deadline still runs past the worst-case bound")
}

// A file over khMaxFile bytes is unknown before connecting: the read and
// the copies it is written to are bounded by it.
func TestVerifyKnownHostsFileTooLargeIsUnknown(t *testing.T) {
	fx := newKHFixture(t, hybrid)
	var b strings.Builder
	for b.Len() <= khMaxFile {
		b.WriteString("# pad\n")
	}
	c := khCase{class: "SIZE", name: "file over the read bound", content: b.String(), line: -1, host: "localhost"}
	kh := writeCase(t, c)
	before := fx.s.accepted.Load()
	r := caseRun(t, fx.s, fx.client(c, kh))
	wantNoConnection(t, "SIZE file over the read bound", fx.s, before, r)
	if !strings.Contains(r.f.Evidence, strconv.Itoa(khMaxFile)) {
		t.Errorf("evidence %q does not give the file bound", r.f.Evidence)
	}
}

// Worst case at the bounds: a file of khMaxFile bytes whose lines hold
// the longest patterns (khMaxPattern bytes, khMaxStars stars, the split
// that backtracks most), against the longest name (khMaxName bytes). The
// measured time is logged and must stay comfortably under the verifier's
// default 10s limit.
func TestKnownHostsMatchWorstCase(t *testing.T) {
	if testing.Short() {
		t.Skip("worst-case measurement")
	}
	key := strings.TrimPrefix(knownhosts.Line([]string{"x"}, newEd25519(t).PublicKey()), "x ")
	pat := "*a*" + strings.Repeat("a", khMaxPattern-4) + "b" // 255 bytes, two stars
	if len(pat) != khMaxPattern || strings.Count(pat, "*") != khMaxStars {
		t.Fatalf("boundary pattern %q is not at the bounds", pat)
	}
	var pats []string
	for len(strings.Join(append(pats, pat), ",")) < khMaxLine-len(key)-2 {
		pats = append(pats, pat)
	}
	line := strings.Join(pats, ",") + " " + key + "\n"
	var b strings.Builder
	for b.Len()+len(line) <= khMaxFile {
		b.WriteString(line)
	}
	kh := writeCase(t, khCase{content: b.String()})
	if n, why := khBadLine([]byte(b.String())); n != 0 {
		t.Fatalf("the bounded file must pass the format check: line %d %s", n, why)
	}
	cb, err := knownhosts.New(kh)
	if err != nil {
		t.Fatal(err)
	}
	addr := "[" + strings.Repeat("a", khMaxName) + "]:22"
	for _, what := range []string{"knownTypes probe", "host key check"} {
		k := newEd25519(t).PublicKey()
		start := time.Now()
		_ = cb(addr, &net.TCPAddr{IP: net.IPv4zero}, k)
		got := time.Since(start)
		t.Logf("%s: %d bytes, %d patterns/line, %d-byte name: %v", what, b.Len(), len(pats), khMaxName, got)
		if got > 8*time.Second {
			t.Errorf("%s took %v; the match must stay comfortably under the default 10s limit", what, got)
		}
	}
}
