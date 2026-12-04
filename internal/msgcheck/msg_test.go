package msgcheck

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/guide"
	"github.com/afsharid/pqcheck/internal/machine"
)

func write(t *testing.T, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func plist(key, value string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>ProductName</key>
	<string>macOS</string>
	<key>` + key + `</key>
	<string>` + value + `</string>
</dict>
</plist>
`
}

type reply struct {
	out string
	err error
}

func newSys(t *testing.T, goos string, env map[string]string, r *reply, calls *[]string) machine.System {
	return machine.System{
		GOOS: goos, Root: t.TempDir(), Home: "/home/u",
		Getenv: func(k string) string { return env[k] },
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			*calls = append(*calls, name+" "+strings.Join(args, " "))
			if r == nil {
				return nil, errors.New("no reply")
			}
			return []byte(r.out), r.err
		},
	}
}

// check holds for every messaging finding.
func check(t *testing.T, fs []finding.Finding) {
	t.Helper()
	for _, f := range fs {
		if f.Status == finding.Protected || f.Status == finding.Capable {
			t.Fatalf("messaging finding is %s: %+v", f.Status, f)
		}
		if !strings.HasPrefix(f.ID, "messaging.") || !strings.Contains(f.Detail, "pqcheck cannot see") {
			t.Fatalf("%+v", f)
		}
		if !strings.HasSuffix(f.Fix, guide.URL("messaging")) {
			t.Fatalf("fix %q", f.Fix)
		}
		if f.Status == finding.Unprotected && f.Evidence == "" {
			t.Fatalf("unprotected without evidence: %+v", f)
		}
	}
}

func byID(fs []finding.Finding, id string) []finding.Finding {
	var out []finding.Finding
	for _, f := range fs {
		if f.ID == id {
			out = append(out, f)
		}
	}
	return out
}

func TestIMessage(t *testing.T) {
	cases := []struct {
		name     string
		app      bool
		sysPlist string
		want     finding.Status
		evidence string
		r        *reply // plutil's reply for a binary plist
	}{
		{"14.3.1 is below PQ3", true, plist("ProductVersion", "14.3.1"), finding.Unprotected, `macOS "14.3.1"`, nil},
		{"13.6", true, plist("ProductVersion", "13.6"), finding.Unprotected, `macOS "13.6"`, nil},
		{"10.15.7", true, plist("ProductVersion", "10.15.7"), finding.Unprotected, "", nil},
		{"14.4 is unknown", true, plist("ProductVersion", "14.4"), finding.Unknown, `macOS "14.4"`, nil},
		{"27.2.1 is unknown", true, plist("ProductVersion", "27.2.1"), finding.Unknown, "ProductVersion in", nil},
		{"14 alone is below", true, plist("ProductVersion", "14.0"), finding.Unprotected, "", nil},
		{"unparsed", true, plist("ProductVersion", "fourteen"), finding.Unknown, `"fourteen"`, nil},
		{"no key", true, plist("BuildVersion", "26B131"), finding.Unknown, "", nil},
		{"binary plist", true, "bplist00\x00\x01", finding.Unprotected, `macOS "14.3.1"`, &reply{out: "14.3.1\n"}},
		{"binary plist, plutil fails", true, "bplist00\x00\x01", finding.Unknown, "", &reply{err: errors.New("exit status 1")}},
		{"no plist", true, "", finding.Unknown, "", nil},
		{"no Messages", false, plist("ProductVersion", "13.0"), finding.Unknown, "", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			binary := strings.HasPrefix(c.sysPlist, "bplist") && c.app
			// A binary plist goes to plutil, which takes only a file
			// starting with "/" (machine.PlutilExtract). On a Windows host
			// the temporary root is a drive path, so plutil is refused
			// before it runs and the version is not read.
			if binary && runtime.GOOS == "windows" {
				c.want, c.evidence = finding.Unknown, ""
			}
			var calls []string
			s := newSys(t, "darwin", nil, c.r, &calls)
			if c.app {
				os.MkdirAll(s.Path(messagesApp, "Contents"), 0o755)
			}
			if c.sysPlist != "" {
				write(t, s.Path(systemVersion), c.sysPlist)
			}
			fs := Audit(context.Background(), s)
			check(t, fs)
			im := byID(fs, IDiMessage)
			if len(im) != 1 || im[0].Status != c.want {
				t.Fatalf("%+v", im)
			}
			// Absent only when Messages.app is not there at all.
			if im[0].Absent != !c.app {
				t.Fatalf("absent %v with app %v", im[0].Absent, c.app)
			}
			if !strings.Contains(im[0].Evidence, c.evidence) {
				t.Fatalf("evidence %q lacks %q", im[0].Evidence, c.evidence)
			}
			if c.want == finding.Unprotected && !strings.Contains(im[0].Detail, "macOS 14.4") {
				t.Fatalf("detail %q", im[0].Detail)
			}
			want := 0
			if binary && runtime.GOOS != "windows" {
				want = 1
			}
			if binary && runtime.GOOS == "windows" && !strings.Contains(im[0].Detail, "not on the read-only list") {
				t.Fatalf("detail %q", im[0].Detail)
			}
			if len(calls) != want || want == 1 && calls[0] != machine.Plutil+" -extract ProductVersion raw -o - "+s.Path(systemVersion) {
				t.Fatalf("ran %q", calls)
			}
		})
	}
}

func TestNoIMessageElsewhere(t *testing.T) {
	for _, goos := range []string{"linux", "windows"} {
		var calls []string
		s := newSys(t, goos, nil, nil, &calls)
		os.MkdirAll(s.Path(messagesApp), 0o755)
		if fs := Audit(context.Background(), s); len(byID(fs, IDiMessage)) != 0 {
			t.Fatalf("%s: %+v", goos, fs)
		}
	}
	if fs := Audit(context.Background(), machine.System{GOOS: "freebsd"}); fs != nil {
		t.Fatalf("%+v", fs)
	}
}

func TestSignalDarwin(t *testing.T) {
	var calls []string
	s := newSys(t, "darwin", nil, &reply{out: "7.41.0\n"}, &calls)
	fs := byID(Audit(context.Background(), s), IDSignal)
	if len(fs) != 1 || fs[0].Status != finding.Unknown || fs[0].Evidence != "" || !strings.Contains(fs[0].Detail, "not found") || !fs[0].Absent {
		t.Fatalf("absent: %+v", fs)
	}
	// A Signal.app without an Info.plist is there: not absent.
	os.MkdirAll(s.Path("/Applications/Signal.app"), 0o755)
	if fs := byID(Audit(context.Background(), s), IDSignal); len(fs) != 1 || fs[0].Absent {
		t.Fatalf("app without plist: %+v", fs)
	}
	// A relative home leaves ~/Applications unlooked: not absent.
	rel := newSys(t, "darwin", nil, nil, &calls)
	rel.Home = "home/u"
	if fs := byID(Audit(context.Background(), rel), IDSignal); len(fs) != 1 || fs[0].Absent {
		t.Fatalf("relative home: %+v", fs)
	}
	calls = nil
	write(t, s.Path("/Applications/Signal.app/Contents/Info.plist"), plist("CFBundleShortVersionString", "7.40.1"))
	write(t, s.Path("/home/u/Applications/Signal.app/Contents/Info.plist"), "bplist00")
	all := Audit(context.Background(), s)
	check(t, all)
	fs = byID(all, IDSignal)
	if len(fs) != 2 {
		t.Fatalf("%+v", fs)
	}
	if fs[0].Status != finding.Unknown || fs[0].Version != "7.40.1" || !strings.Contains(fs[0].Evidence, `Signal Desktop "7.40.1" (CFBundleShortVersionString in `) {
		t.Fatalf("%+v", fs[0])
	}
	bin := s.Path("/home/u/Applications/Signal.app/Contents/Info.plist")
	// plutil is refused on a Windows host (see TestIMessage).
	if runtime.GOOS == "windows" {
		if fs[1].Status != finding.Unknown || fs[1].Version != "" || !strings.Contains(fs[1].Evidence, "version not read") || len(calls) != 0 {
			t.Fatalf("%+v, ran %q", fs[1], calls)
		}
		return
	}
	if fs[1].Status != finding.Unknown || fs[1].Version != "7.41.0" || !strings.Contains(fs[1].Evidence, "CFBundleShortVersionString in "+bin) {
		t.Fatalf("%+v", fs[1])
	}
	if len(calls) != 1 || calls[0] != machine.Plutil+" -extract CFBundleShortVersionString raw -o - "+bin {
		t.Fatalf("ran %q", calls)
	}
}

func TestSignalLinux(t *testing.T) {
	for _, c := range []struct {
		name    string
		dpkg    bool
		r       *reply
		version string
		n       int
		absent  bool
	}{
		{"installed", true, &reply{out: "ii  7.40.1"}, "7.40.1", 1, false},
		{"debian revision", true, &reply{out: "ii  1:7.40.1-1"}, "7.40.1", 1, false},
		{"removed, config left", true, &reply{out: "rc  7.40.1"}, "", 0, true},
		{"failed without an exit status", true, &reply{err: errors.New("exit status 1")}, "", 0, false},
		{"not installed (exit 1)", true, &reply{err: exitErr(1)}, "", 0, true},
		{"dpkg-query exit 2", true, &reply{err: exitErr(2)}, "", 0, false},
		{"no dpkg", false, &reply{out: "ii  7.40.1"}, "", 0, true},
		{"empty version", true, &reply{out: "ii "}, "", 0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var calls []string
			s := newSys(t, "linux", map[string]string{"PATH": "/usr/bin"}, c.r, &calls)
			if c.dpkg {
				write(t, s.Path(dpkgQuery), "")
			}
			all := Audit(context.Background(), s)
			check(t, all)
			fs := byID(all, IDSignal)
			if c.n == 0 {
				if len(fs) != 1 || fs[0].Evidence != "" || !strings.Contains(fs[0].Detail, "not found") || fs[0].Absent != c.absent {
					t.Fatalf("absent want %v: %+v", c.absent, fs)
				}
			} else if len(fs) != c.n || fs[0].Version != c.version || fs[0].Status != finding.Unknown || !strings.Contains(fs[0].Evidence, "dpkg-query package signal-desktop") {
				t.Fatalf("%+v", fs)
			}
			want := 0
			if c.dpkg {
				want = 1
			}
			if len(calls) != want || (want == 1 && calls[0] != dpkgQuery+" -W -f=${db:Status-Abbrev} ${Version} signal-desktop") {
				t.Fatalf("calls %v", calls)
			}
		})
	}
	// No dpkg-query, snap or Flatpak: absent only when PATH is searchable
	// and no entry has signal-desktop.
	for _, c := range []struct {
		name, path, bin string
		absent          bool
	}{
		{"PATH clean", "/usr/bin:/usr/local/bin", "", true},
		{"signal-desktop on PATH", "/usr/bin:/usr/local/bin", "/usr/local/bin/signal-desktop", false},
		{"relative PATH entry", "/usr/bin:bin", "", false},
		{"no PATH", "", "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var calls []string
			s := newSys(t, "linux", map[string]string{"PATH": c.path}, nil, &calls)
			if c.bin != "" {
				write(t, s.Path(c.bin), "")
			}
			fs := byID(Audit(context.Background(), s), IDSignal)
			if len(fs) != 1 || fs[0].Status != finding.Unknown || fs[0].Absent != c.absent || len(calls) != 0 {
				t.Fatalf("absent want %v: %+v, ran %q", c.absent, fs, calls)
			}
		})
	}
	t.Run("snap and flatpak", func(t *testing.T) {
		var calls []string
		s := newSys(t, "linux", nil, nil, &calls)
		write(t, s.Path("/snap/signal-desktop/current/meta/snap.yaml"), "name: signal-desktop\nversion: '7.40.1'\n")
		os.MkdirAll(s.Path("/home/u/.local/share/flatpak/app/org.signal.Signal/current"), 0o755)
		write(t, s.Path("/var/lib/flatpak/app/org.signal.Signal/x"), "")
		fs := byID(Audit(context.Background(), s), IDSignal)
		if len(fs) != 3 || fs[0].Version != "7.40.1" || !strings.Contains(fs[0].Evidence, "snap.yaml") {
			t.Fatalf("%+v", fs)
		}
		for _, f := range fs[1:] {
			if f.Version != "" || !strings.Contains(f.Evidence, "Flatpak directory present; version not read") {
				t.Fatalf("%+v", f)
			}
		}
	})
	t.Run("snap without version", func(t *testing.T) {
		var calls []string
		s := newSys(t, "linux", nil, nil, &calls)
		write(t, s.Path("/snap/signal-desktop/current/meta/snap.yaml"), "name: signal-desktop\n")
		fs := byID(Audit(context.Background(), s), IDSignal)
		if len(fs) != 1 || fs[0].Version != "" || !strings.Contains(fs[0].Evidence, "version not read") {
			t.Fatalf("%+v", fs)
		}
	})
}

func TestSignalWindows(t *testing.T) {
	var calls []string
	env := map[string]string{"LOCALAPPDATA": `/Users/u/AppData/Local`}
	s := newSys(t, "windows", env, nil, &calls)
	fs := byID(Audit(context.Background(), s), IDSignal)
	if len(fs) != 1 || fs[0].Evidence != "" || !strings.Contains(fs[0].Detail, "signal-desktop") || !fs[0].Absent {
		t.Fatalf("absent: %+v", fs)
	}
	write(t, s.Path(env["LOCALAPPDATA"], "Programs", "signal-desktop", "Signal.exe"), "")
	all := Audit(context.Background(), s)
	check(t, all)
	fs = byID(all, IDSignal)
	if len(fs) != 1 || fs[0].Status != finding.Unknown || !strings.HasSuffix(fs[0].Client, "Signal.exe") || !strings.Contains(fs[0].Evidence, "version not read") {
		t.Fatalf("%+v", fs)
	}
	s = newSys(t, "windows", nil, nil, &calls)
	if fs := byID(Audit(context.Background(), s), IDSignal); len(fs) != 1 || !strings.Contains(fs[0].Detail, "LOCALAPPDATA is not set") || fs[0].Absent {
		t.Fatalf("%+v", fs)
	}
	// A network or relative LOCALAPPDATA is not looked in, even where a
	// Signal.exe would be found under the test root.
	for v, want := range map[string]string{
		"//server/share/Local": "is a network path, which audit does not open",
		`\\server\share\Local`: "is a network path, which audit does not open",
		"Local":                "is not an absolute path",
	} {
		s = newSys(t, "windows", map[string]string{"LOCALAPPDATA": v}, nil, &calls)
		write(t, s.Path("server/share/Local/Programs/signal-desktop/Signal.exe"), "")
		write(t, s.Path("Local/Programs/signal-desktop/Signal.exe"), "")
		if fs := byID(Audit(context.Background(), s), IDSignal); len(fs) != 1 || fs[0].Status != finding.Unknown || fs[0].Client != "" || !strings.Contains(fs[0].Detail, want) || fs[0].Absent {
			t.Fatalf("%q: %+v", v, fs)
		}
	}
	if len(calls) != 0 {
		t.Fatalf("ran %v", calls)
	}
}

// The Signal threshold table is empty today; a row would make an older
// version unprotected and leave a newer one unknown.
func TestSignalThreshold(t *testing.T) {
	old := signalPQXDH
	t.Cleanup(func() { signalPQXDH = old })
	signalPQXDH = []threshold{{[]int{6, 30}, "test source"}}
	if f := judgeSignal(install{version: "6.29.9", from: "x"}); f.Status != finding.Unprotected || !strings.Contains(f.Detail, "6.30 or later (test source)") {
		t.Fatalf("%+v", f)
	}
	for _, v := range []string{"6.30", "6.30.0", "7.1", "garbage", ""} {
		if f := judgeSignal(install{version: v, from: "x"}); f.Status != finding.Unknown {
			t.Fatalf("%q: %+v", v, f)
		}
	}
	if len(old) != 0 {
		t.Fatal("the Signal Desktop threshold table needs a primary source per row (docs/FACTS.md)")
	}
}

func TestRunRefuses(t *testing.T) {
	var calls []string
	s := newSys(t, "linux", nil, &reply{}, &calls)
	for _, args := range [][]string{{"-W", "signal-desktop"}, append(append([]string{}, dpkgArgs...), "x")} {
		if _, err := run(context.Background(), s, dpkgQuery, args...); !errors.Is(err, errRefused) {
			t.Fatal(args)
		}
	}
	for _, args := range [][]string{
		{"-extract", "k", "raw", "-o", "out.txt", "/f"}, {"-replace", "k", "-string", "v", "/f"},
		{"-extract", "-o", "raw", "-o", "-", "/f"}, {"-extract", "k", "raw", "-o", "-", "f"},
		{"-convert", "xml1", "/f"}, {"-extract", "k", "raw", "-o", "-", "/f", "/g"},
	} {
		if _, err := run(context.Background(), s, machine.Plutil, args...); !errors.Is(err, errRefused) {
			t.Fatal(args)
		}
	}
	if _, err := run(context.Background(), s, "/usr/bin/apt", dpkgArgs...); !errors.Is(err, errRefused) || len(calls) != 0 {
		t.Fatal(calls)
	}
	if _, err := run(context.Background(), s, machine.Plutil, "-extract", "k", "raw", "-o", "-", "/f"); err != nil || len(calls) != 1 {
		t.Fatal(err, calls)
	}
}

func TestBelow(t *testing.T) {
	for _, c := range []struct {
		v    string
		want bool
	}{{"14.3.9", true}, {"14.4", false}, {"14.4.1", false}, {"14", false}, {"13.99", true}, {"15.0", false}, {"9.9", true}} {
		v := parse(c.v)
		if c.v == "14" {
			if v != nil {
				t.Fatal("bare major parsed")
			}
			continue
		}
		if got := below(v, []int{14, 4}); got != c.want {
			t.Errorf("%s: %v", c.v, got)
		}
	}
	if ver(strings.Repeat("9", 80)) == strings.Repeat("9", 80) {
		t.Fatal("not cut")
	}
}

// An empty or relative home is not joined: ~/Applications and the user
// Flatpak would be read from the working directory (under Root here).
func TestSignalHomeNotAbsolute(t *testing.T) {
	for _, home := range []string{"", "home/u", "./u"} {
		var calls []string
		s := newSys(t, "darwin", nil, &reply{out: "7.41.0\n"}, &calls)
		s.Home = home
		if home != "" { // an empty home would join to /Applications itself here
			write(t, s.Path(home, "Applications/Signal.app/Contents/Info.plist"), plist("CFBundleShortVersionString", "7.40.1"))
		}
		fs := byID(Audit(context.Background(), s), IDSignal)
		if len(fs) != 1 || fs[0].Evidence != "" || !strings.Contains(fs[0].Detail, "not ~/Applications/Signal.app, since the home directory") {
			t.Errorf("darwin %q: %+v", home, fs)
		}

		s = newSys(t, "linux", nil, nil, &calls)
		s.Home = home
		os.MkdirAll(s.Path(home, ".local/share/flatpak/app/org.signal.Signal"), 0o755)
		fs = byID(Audit(context.Background(), s), IDSignal)
		if len(fs) != 1 || fs[0].Evidence != "" || !strings.Contains(fs[0].Detail, "not ~/.local/share/flatpak/app/org.signal.Signal, since the home directory") {
			t.Errorf("linux %q: %+v", home, fs)
		}
	}
}

// exitErr carries an exit status as an *exec.ExitError does
// (machine.ExitCode).
type exitErr int

func (e exitErr) Error() string { return fmt.Sprintf("exit status %d", int(e)) }
func (e exitErr) ExitCode() int { return int(e) }
