package wgcheck

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/guide"
	"github.com/afsharid/pqcheck/internal/machine"
)

// The keys below are made up; the layout is what `wg show` from
// wireguard-tools v1.0.20210914 printed with WG_HIDE_KEYS=always for
// kernel interfaces in Docker (docs/FACTS.md, "WireGuard").
const (
	pubA = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	pubB = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
	pubC = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="
)

const wg0 = "interface: wg0\n" +
	"  public key: " + pubA + "\n" +
	"  private key: (hidden)\n" +
	"  listening port: 51820\n" +
	"\n" +
	"peer: " + pubB + "\n" +
	"  preshared key: (hidden)\n" +
	"  endpoint: 192.0.2.1:51820\n" +
	"  allowed ips: 10.0.0.2/32\n" +
	"  persistent keepalive: every 25 seconds\n" +
	"\n" +
	"peer: " + pubC + "\n" +
	"  allowed ips: 10.0.0.3/32\n"

const wg1 = "interface: wg1\n" +
	"  public key: " + pubC + "\n" +
	"  private key: (hidden)\n" +
	"\n" +
	"peer: " + pubA + "\n" +
	"  preshared key: (hidden)\n" +
	"  allowed ips: 10.1.0.2/32\n"

const wg2 = "interface: wg2\n" +
	"  public key: " + pubB + "\n" +
	"  private key: (hidden)\n"

type fake struct {
	out   string
	err   error
	calls []string
}

func (f *fake) run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, filepath.ToSlash(name)+" "+strings.Join(args, " "))
	return []byte(f.out), f.err
}

// sys makes a system with wg in /usr/bin, unless noWG.
func sys(t *testing.T, goos string, f *fake, noWG bool) machine.System {
	t.Helper()
	root := t.TempDir()
	name, sep := "wg", ":"
	if goos == "windows" {
		name, sep = "wg.exe", ";"
	}
	if !noWG {
		p := filepath.Join(root, "usr", "bin", name)
		os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return machine.System{
		GOOS: goos, Root: root, Home: "/home/u",
		Getenv: func(k string) string {
			if k == "PATH" {
				return strings.ReplaceAll("/usr/bin:relative", ":", sep)
			}
			return ""
		},
		Run: f.run,
	}
}

func TestAudit(t *testing.T) {
	cases := []struct {
		name, out, evidence, detail string
		status                      finding.Status
	}{
		{"peer without a preshared key", wg0 + "\n" + wg1 + "\n" + wg2,
			"wg0: 1 of 2 peers with a preshared key; wg1: 1 of 1 peers with a preshared key; wg2: 0 of 0 peers with a preshared key", "", finding.Unprotected},
		{"every peer has one", wg1, "wg1: 1 of 1 peers with a preshared key", "", finding.Protected},
		{"empty interface beside a protected one", wg1 + "\n" + wg2,
			"wg1: 1 of 1 peers with a preshared key; wg2: 0 of 0 peers with a preshared key", "", finding.Protected},
		{"CRLF", strings.ReplaceAll(wg1, "\n", "\r\n"), "wg1: 1 of 1 peers with a preshared key", "", finding.Protected},
		{"no peer", wg2, "", "wg2: 0 of 0 peers", finding.Unknown},
		{"no interface", "", "", "no WireGuard interface is up", finding.Unknown},
		{"odd interface name", strings.Replace(wg1, "wg1", "wg1;rm -rf", 1), "?: 1 of 1 peers with a preshared key", "", finding.Protected},
		{"preshared key shown", strings.Replace(wg1, "(hidden)\n  allowed", pubB+"\n  allowed", 1), "", "not understood", finding.Unknown},
		{"private key shown", strings.Replace(wg1, "private key: (hidden)", "private key: "+pubB, 1), "", "not understood", finding.Unknown},
		{"two preshared key lines", strings.Replace(wg1, "  preshared key: (hidden)\n", "  preshared key: (hidden)\n  preshared key: (hidden)\n", 1), "", "not understood", finding.Unknown},
		{"preshared key before a peer", strings.Replace(wg1, "  private key: (hidden)\n", "  preshared key: (hidden)\n", 1), "", "not understood", finding.Unknown},
		{"private key in a peer", wg1 + "  private key: (hidden)\n", "", "not understood", finding.Unknown},
		{"colour", "\x1b[0m" + wg1, "", "escape", finding.Unknown},
		{"text before an interface", "Unable to access interface wg0\n" + wg1, "", "not understood", finding.Unknown},
		{"unknown line", wg1 + "warning: something\n", "", "not understood", finding.Unknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &fake{out: c.out}
			got := Audit(context.Background(), sys(t, "linux", f, false))
			if len(got) != 1 {
				t.Fatalf("%d findings", len(got))
			}
			g := got[0]
			if g.ID != ID || g.Status != c.status || g.Evidence != c.evidence || !strings.Contains(g.Detail, c.detail) {
				t.Fatalf("got %+v", g)
			}
			if filepath.ToSlash(g.Client) != "/usr/bin/wg" {
				t.Fatalf("client %q", g.Client)
			}
			if strings.Join(f.calls, "|") != "/usr/bin/wg show" {
				t.Fatalf("calls %q", f.calls)
			}
			all := g.Evidence + g.Detail + g.Fix
			for _, k := range []string{pubA, pubB, pubC, "192.0.2.1", "10.0.0.2", "10.1.0.2"} {
				if strings.Contains(all, k) {
					t.Fatalf("finding holds %q: %+v", k, g)
				}
			}
			if g.Status != finding.Protected && !strings.Contains(g.Fix, guide.URL(guideName)) {
				t.Fatalf("fix %q", g.Fix)
			}
		})
	}
}

func TestNoWG(t *testing.T) {
	f := &fake{}
	g := Audit(context.Background(), sys(t, "linux", f, true))[0]
	if g.Status != finding.Unknown || !strings.Contains(g.Detail, "no wg executable") || len(f.calls) != 0 {
		t.Fatalf("got %+v, calls %q", g, f.calls)
	}
}

// As a user without CAP_NET_ADMIN, `wg show` printed nothing and exited 1.
func TestNotPermitted(t *testing.T) {
	f := &fake{err: errors.New("exit status 1")}
	g := Audit(context.Background(), sys(t, "linux", f, false))[0]
	if g.Status != finding.Unknown || !strings.Contains(g.Detail, "administrator") {
		t.Fatalf("got %+v", g)
	}
}

func TestWindows(t *testing.T) {
	f := &fake{out: strings.ReplaceAll(wg1, "\n", "\r\n")}
	g := Audit(context.Background(), sys(t, "windows", f, false))[0]
	if g.Status != finding.Protected || len(f.calls) != 1 || !strings.HasSuffix(f.calls[0], "/usr/bin/wg.exe show") {
		t.Fatalf("got %+v, calls %q", g, f.calls)
	}
}

func TestRunAllowList(t *testing.T) {
	f := &fake{}
	s := sys(t, "linux", f, false)
	for _, c := range [][]string{
		{"/usr/bin/wg", "show"},
		{`C:\Program Files\WireGuard\wg.exe`, "show"},
	} {
		if _, err := run(context.Background(), s, c[0], c[1:]...); err != nil {
			t.Errorf("%q refused: %v", c, err)
		}
	}
	n := len(f.calls)
	for _, c := range [][]string{
		{"/usr/bin/wg"},
		{"/usr/bin/wg", "show", "all"},
		{"/usr/bin/wg", "show", "all", "preshared-keys"},
		{"/usr/bin/wg", "show", "all", "private-key"},
		{"/usr/bin/wg", "show", "all", "dump"},
		{"/usr/bin/wg", "show", "wg0", "preshared-keys"},
		{"/usr/bin/wg", "show", "wg0"},
		{"/usr/bin/wg", "showconf", "wg0"},
		{"/usr/bin/wg", "set", "wg0"},
		{"/usr/bin/wg", "--version"},
		{"/usr/bin/wg-quick", "show"},
		{"/usr/bin/awg", "show"},
		{"/usr/bin/sh", "show"},
	} {
		if _, err := run(context.Background(), s, c[0], c[1:]...); !errors.Is(err, errRefused) {
			t.Errorf("%q not refused", c)
		}
	}
	if len(f.calls) != n {
		t.Fatalf("ran %q", f.calls[n:])
	}
}
