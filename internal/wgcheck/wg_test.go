package wgcheck

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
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

// fake answers `show` with out and err, and `show interfaces` with names
// and namesErr; names defaults to the interface names in out, as wg prints
// them (space-separated, one newline; nothing when there are none).
type fake struct {
	out      string
	err      error
	names    *string
	namesErr error
	calls    []string
}

func (f *fake) run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, filepath.ToSlash(name)+" "+strings.Join(args, " "))
	if strings.Join(args, " ") != "show interfaces" {
		return []byte(f.out), f.err
	}
	if f.names != nil {
		return []byte(*f.names), f.namesErr
	}
	var ns []string
	for _, line := range strings.Split(f.out, "\n") {
		if n, ok := strings.CutPrefix(strings.TrimRight(line, "\r"), "interface: "); ok {
			ns = append(ns, n)
		}
	}
	if len(ns) == 0 {
		return nil, f.namesErr
	}
	return []byte(strings.Join(ns, " ") + "\n"), f.namesErr
}

func ptr(s string) *string { return &s }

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
		{"odd interface name", strings.Replace(wg1, "wg1", "wg1;rm", 1), "", "did not show every interface", finding.Unknown},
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
			want := "/usr/bin/wg show|/usr/bin/wg show interfaces"
			if strings.Contains(c.detail, "not understood") || c.detail == "escape" {
				want = "/usr/bin/wg show"
			}
			if strings.Join(f.calls, "|") != want {
				t.Fatalf("calls %q, want %q", f.calls, want)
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
	// PATH also has a relative entry: no observation that wg is absent.
	if g.Status != finding.Unknown || g.Absent || !strings.Contains(g.Detail, "no wg executable") || len(f.calls) != 0 {
		t.Fatalf("got %+v, calls %q", g, f.calls)
	}
}

// Absent: no PATH entry has a wg, and on macOS no WireGuard.app, on Windows
// no WireGuard folder under an absolute %ProgramFiles%.
func TestWGAbsent(t *testing.T) {
	for _, c := range []struct {
		goos, app, pf string
		want          bool
	}{
		{"linux", "", "", true},
		{"darwin", "", "", true},
		{"darwin", "/Applications/WireGuard.app", "", false},
		// Tests root Windows paths in a temporary directory: "/x" is absolute.
		{"windows", "", "/Program Files", true},
		{"windows", "/Program Files/WireGuard", "/Program Files", false},
		{"windows", "", "", false},
		{"windows", "", "Program Files", false},
		// No install places are known on another system: never absent.
		{"freebsd", "", "", false},
	} {
		f := &fake{}
		s := sys(t, c.goos, f, true)
		if c.goos == "linux" {
			cleanLinux(t, s)
		}
		if c.app != "" {
			os.MkdirAll(s.Path(c.app), 0o755)
		}
		s.Getenv = func(k string) string {
			switch k {
			case "PATH":
				return "/usr/bin"
			case "ProgramFiles":
				return c.pf
			}
			return ""
		}
		g := Audit(context.Background(), s)[0]
		if g.Status != finding.Unknown || g.Absent != c.want || len(f.calls) != 0 {
			t.Errorf("%s app %q ProgramFiles %q: %+v, want absent %v", c.goos, c.app, c.pf, g, c.want)
		}
	}
}

// cleanLinux gives s a /sys/class/net with a loopback and an Ethernet
// interface, as Linux lists them, and none of linuxDirs.
func cleanLinux(t *testing.T, s machine.System) {
	t.Helper()
	write := func(p, data string) {
		t.Helper()
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(s.Path(netDir, "lo", "uevent"), "INTERFACE=lo\nIFINDEX=1\n")
	write(s.Path(netDir, "eth0", "uevent"), "INTERFACE=eth0\nIFINDEX=2\n")
}

// On Linux absent also needs /etc/wireguard and both socket directories
// Missing and no interface whose uevent says DEVTYPE=wireguard, the line
// a kernel WireGuard interface had in Docker (docs/FACTS.md, "Absent
// items").
func TestWGAbsentLinux(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(t *testing.T, s machine.System)
		want bool
	}{
		{"clean", func(*testing.T, machine.System) {}, true},
		{"/etc/wireguard", func(t *testing.T, s machine.System) { os.MkdirAll(s.Path("/etc/wireguard"), 0o700) }, false},
		{"/run/wireguard", func(t *testing.T, s machine.System) { os.MkdirAll(s.Path("/run/wireguard"), 0o755) }, false},
		{"/var/run/wireguard", func(t *testing.T, s machine.System) { os.MkdirAll(s.Path("/var/run/wireguard"), 0o755) }, false},
		{"wireguard interface", func(t *testing.T, s machine.System) {
			p := s.Path(netDir, "wg0")
			os.MkdirAll(p, 0o755)
			os.WriteFile(filepath.Join(p, "uevent"), []byte("DEVTYPE=wireguard\nINTERFACE=wg0\nIFINDEX=3\n"), 0o644)
		}, false},
		{"other DEVTYPE", func(t *testing.T, s machine.System) {
			p := s.Path(netDir, "wg0")
			os.MkdirAll(p, 0o755)
			os.WriteFile(filepath.Join(p, "uevent"), []byte("DEVTYPE=wlan\nINTERFACE=wg0\n"), 0o644)
		}, true},
		{"interface without uevent", func(t *testing.T, s machine.System) { os.MkdirAll(s.Path(netDir, "x0"), 0o755) }, true},
		{"no /sys/class/net", func(t *testing.T, s machine.System) { os.RemoveAll(s.Path("/sys")) }, false},
		{"uevent not a file", func(t *testing.T, s machine.System) { os.MkdirAll(s.Path(netDir, "x0", "uevent"), 0o755) }, false},
		{"/sys/class/net unreadable", func(t *testing.T, s machine.System) {
			if runtime.GOOS == "windows" || os.Geteuid() == 0 {
				t.Skip("needs POSIX permissions and a non-root user")
			}
			p := s.Path(netDir)
			os.Chmod(p, 0)
			t.Cleanup(func() { os.Chmod(p, 0o755) })
		}, false},
		{"uevent unreadable", func(t *testing.T, s machine.System) {
			if runtime.GOOS == "windows" || os.Geteuid() == 0 {
				t.Skip("needs POSIX permissions and a non-root user")
			}
			os.Chmod(s.Path(netDir, "eth0", "uevent"), 0)
		}, false},
		{"/etc not stat'able", func(t *testing.T, s machine.System) {
			if runtime.GOOS == "windows" || os.Geteuid() == 0 {
				t.Skip("needs POSIX permissions and a non-root user")
			}
			p := s.Path("/etc")
			os.MkdirAll(p, 0o755)
			os.Chmod(p, 0)
			t.Cleanup(func() { os.Chmod(p, 0o755) })
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fake{}
			s := sys(t, "linux", f, true)
			s.Getenv = func(k string) string {
				if k == "PATH" {
					return "/usr/bin"
				}
				return ""
			}
			cleanLinux(t, s)
			c.edit(t, s)
			g := Audit(context.Background(), s)[0]
			if g.Status != finding.Unknown || g.Absent != c.want || len(f.calls) != 0 {
				t.Fatalf("%+v, want absent %v", g, c.want)
			}
		})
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

// Observed in Docker as uid 65534 (docs/FACTS.md, "WireGuard"): with
// kernel interfaces wg0 and wg1 unreadable and a userspace interface wgu
// readable, `wg show` printed wgu only and exited 0, while
// `wg show interfaces` printed "wg0 wg1 wgu".
func TestInterfacesCrossCheck(t *testing.T) {
	for _, c := range []struct {
		name     string
		out      string
		names    *string
		namesErr error
		want     finding.Status
	}{
		{"partly readable", wg1, ptr("wg0 wg1 wgu\n"), nil, finding.Unknown},
		{"extra shown", wg0 + "\n" + wg1, ptr("wg0\n"), nil, finding.Unknown},
		{"same names", wg0 + "\n" + wg1, ptr("wg1 wg0\n"), nil, finding.Unprotected},
		{"same names, CRLF", strings.ReplaceAll(wg1, "\n", "\r\n"), ptr("wg1\r\n"), nil, finding.Protected},
		{"listing failed", wg1, ptr(""), errors.New("exit status 1"), finding.Unknown},
		{"listing failed with names", wg1, ptr("wg1\n"), errors.New("exit status 1"), finding.Unknown},
		{"bad listed name", wg1, ptr("wg1 wg/0\n"), nil, finding.Unknown},
		{"duplicate listed name", wg1, ptr("wg1 wg1\n"), nil, finding.Unknown},
		{"listed but none shown", "", ptr("wg0\n"), nil, finding.Unknown},
		{"none either way", "", ptr(""), nil, finding.Unknown},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fake{out: c.out, names: c.names, namesErr: c.namesErr}
			g := Audit(context.Background(), sys(t, "linux", f, false))[0]
			if g.Status != c.want {
				t.Fatalf("got %+v", g)
			}
			if c.want == finding.Unknown && c.out != "" && !strings.Contains(g.Detail, "wg did not show every interface") {
				t.Fatalf("detail %q", g.Detail)
			}
			if c.want == finding.Unknown && g.Evidence != "" {
				t.Fatalf("evidence %q", g.Evidence)
			}
		})
	}
}

// When this account can write to wg's socket directory, wg is not run:
// it would delete a stale socket there.
// The guard against wg deleting a stale socket: a socket directory this
// account may write to stops wg from running, on every system but Windows.
// writable is replaced here so the rule runs on every host;
// TestSocketDirWritableReal (unix only) checks the real writable.
func TestSocketDirGuard(t *testing.T) {
	real := writable
	t.Cleanup(func() { writable = real })
	for _, d := range sockDirs {
		var asked []string
		for _, goos := range []string{"linux", "darwin", "windows"} {
			f := &fake{out: wg1}
			s := sys(t, goos, f, false)
			asked = nil
			writable = func(dir string) bool { asked = append(asked, dir); return dir == s.Path(d) }
			g := Audit(context.Background(), s)[0]
			if goos == "windows" {
				if g.Status != finding.Protected || len(f.calls) != 2 || len(asked) != 0 {
					t.Fatalf("%s %s: got %+v, calls %q, asked %q", goos, d, g, f.calls, asked)
				}
				continue
			}
			if g.Status != finding.Unknown || len(f.calls) != 0 || !strings.Contains(g.Detail, "can write to "+d) {
				t.Fatalf("%s %s: got %+v, calls %q", goos, d, g, f.calls)
			}
		}
	}
}

func TestWindows(t *testing.T) {
	f := &fake{out: strings.ReplaceAll(wg1, "\n", "\r\n")}
	s := sys(t, "windows", f, false)
	os.MkdirAll(s.Path("/var/run/wireguard"), 0o700) // not looked at on Windows
	g := Audit(context.Background(), s)[0]
	if g.Status != finding.Protected || len(f.calls) != 2 || !strings.HasSuffix(f.calls[0], "/usr/bin/wg.exe show") || !strings.HasSuffix(f.calls[1], "/usr/bin/wg.exe show interfaces") {
		t.Fatalf("got %+v, calls %q", g, f.calls)
	}
}

func TestRunAllowList(t *testing.T) {
	f := &fake{}
	s := sys(t, "linux", f, false)
	for _, c := range [][]string{
		{"/usr/bin/wg", "show"},
		{"/usr/bin/wg", "show", "interfaces"},
		{`C:\Program Files\WireGuard\wg.exe`, "show"},
		{`C:\Program Files\WireGuard\wg.exe`, "show", "interfaces"},
	} {
		if _, err := run(context.Background(), s, c[0], c[1:]...); err != nil {
			t.Errorf("%q refused: %v", c, err)
		}
	}
	n := len(f.calls)
	for _, c := range [][]string{
		{"/usr/bin/wg"},
		{"/usr/bin/wg", "show", "all"},
		{"/usr/bin/wg", "show", "interfaces", "x"},
		{"/usr/bin/wg", "show", "Interfaces"},
		{"/usr/bin/wg", "interfaces"},
		{"/usr/bin/wg", "show", "all", "preshared-keys"},
		{"/usr/bin/wg", "show", "all", "private-key"},
		{"/usr/bin/wg", "show", "all", "dump"},
		{"/usr/bin/wg", "show", "wg0", "preshared-keys"},
		{"/usr/bin/wg", "show", "wg0"},
		{"/usr/bin/wg", "showconf", "wg0"},
		{"/usr/bin/wg", "showconf"},
		{"/usr/bin/wg", "dump"},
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
