package browsercheck

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/machine"
)

func plistXML(kv ...string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleName</key>
	<string>x</string>
	<key>LSEnvironment</key>
	<dict><key>CFBundleShortVersionString</key><string>999.0</string></dict>
`)
	for i := 0; i+1 < len(kv); i += 2 {
		b.WriteString("\t<key>" + kv[i] + "</key>\n\t<string>" + kv[i+1] + "</string>\n")
	}
	b.WriteString("</dict>\n</plist>\n")
	return b.String()
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// recorder answers commands from a table and records every call.
type recorder struct {
	mu    sync.Mutex
	calls [][]string
	out   map[string]string // joined argv -> output; absent means failure
}

func (r *recorder) run(_ context.Context, name string, args ...string) ([]byte, error) {
	argv := append([]string{name}, args...)
	r.mu.Lock()
	r.calls = append(r.calls, argv)
	r.mu.Unlock()
	if o, ok := r.out[strings.Join(argv, " ")]; ok {
		return []byte(o), nil
	}
	return nil, errors.New("exit status 1")
}

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func byID(fs []finding.Finding) map[string][]finding.Finding {
	m := map[string][]finding.Finding{}
	for _, f := range fs {
		m[f.ID] = append(m[f.ID], f)
	}
	return m
}

func TestDarwin(t *testing.T) {
	root := t.TempDir()
	home := "/Users/u"
	s := System{GOOS: "darwin", Root: root, Home: home, Getenv: env(nil)}
	write(t, s.path("/Applications/Google Chrome.app/Contents/Info.plist"), plistXML("CFBundleShortVersionString", "130.0.6723.92"))
	write(t, s.path(home, "Applications/Firefox.app/Contents/Info.plist"), plistXML("CFBundleShortVersionString", "133.0"))
	write(t, s.path("/Applications/Microsoft Edge.app/Contents/Info.plist"), "bplist00binary")
	write(t, s.path("/Applications/Safari.app/Contents/Info.plist"), plistXML("CFBundleShortVersionString", "18.6"))
	write(t, s.path("/System/Library/CoreServices/SystemVersion.plist"), plistXML("ProductName", "macOS", "ProductVersion", "15.6.1"))
	edgePlist := s.path("/Applications/Microsoft Edge.app/Contents/Info.plist")
	r := &recorder{out: map[string]string{
		plutil + " -extract CFBundleShortVersionString raw -o - " + edgePlist: "131.0.2903.48\n",
	}}
	s.Run = r.run

	got := byID(Audit(context.Background(), s))
	want := map[string]struct {
		st      finding.Status
		version string
		detail  string
	}{
		"browser.chrome":  {finding.Unprotected, "130.0.6723.92", "X25519Kyber768Draft00"},
		"browser.firefox": {finding.Unknown, "133.0", "HTTP/3"},
		"browser.edge":    {finding.Unknown, "131.0.2903.48", ObserveURL},
		"browser.safari":  {finding.Unprotected, "18.6", "macOS 26"},
	}
	// Edge's binary Info.plist goes to plutil, which takes only a file
	// starting with "/" (machine.PlutilExtract). On a Windows host the
	// temporary root is a drive path, so plutil is refused and no version
	// is read.
	if runtime.GOOS == "windows" {
		want["browser.edge"] = struct {
			st      finding.Status
			version string
			detail  string
		}{finding.Unknown, "", "could not parse"}
	}
	for id, w := range want {
		fs := got[id]
		if len(fs) != 1 || fs[0].Status != w.st || fs[0].Version != w.version || !strings.Contains(fs[0].Detail, w.detail) {
			t.Errorf("%s: got %+v, want %v", id, fs, w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("findings %v", got)
	}
}

func TestDarwinSafariOnTahoe(t *testing.T) {
	root := t.TempDir()
	s := System{GOOS: "darwin", Root: root, Home: "/h", Getenv: env(nil), Run: (&recorder{}).run}
	write(t, s.path("/Applications/Safari.app/Contents/Info.plist"), plistXML("CFBundleShortVersionString", "26.0"))
	for mv, st := range map[string]finding.Status{"26.0": finding.Unknown, "27.2.1": finding.Unknown, "25.9": finding.Unprotected, "garbage": finding.Unknown, "26": finding.Unknown} {
		write(t, s.path("/System/Library/CoreServices/SystemVersion.plist"), plistXML("ProductVersion", mv))
		fs := Audit(context.Background(), s)
		if len(fs) != 1 || fs[0].Status != st {
			t.Errorf("macOS %s: got %+v, want %s", mv, fs, st)
		}
	}
}

func TestLinux(t *testing.T) {
	root := t.TempDir()
	s := System{GOOS: "linux", Root: root, Home: "/home/u", Getenv: env(nil)}
	write(t, s.path("/usr/lib/firefox/application.ini"), "[App]\nVendor=Mozilla\nName=Firefox\nVersion=128.5.0esr\n")
	write(t, s.path("/snap/chromium/current/meta/snap.yaml"), "name: chromium\nversion: '131.0.6778.85'\n")
	write(t, s.path("/home/u/.local/share/flatpak/app/org.mozilla.firefox/current/active/files/lib/firefox/application.ini"), "[App]\nVersion=140.0\n")
	write(t, s.path(dpkgQuery), "")
	write(t, s.path(rpmBin), "")
	q := dpkgQuery + " -W -f=${db:Status-Abbrev} ${Version} "
	r := &recorder{out: map[string]string{
		q + "google-chrome-stable":                 "ii  131.0.6778.85-1",
		q + "firefox":                              "ii  1:1snap1-0ubuntu5",
		q + "microsoft-edge-stable":                "rc  130.0.2849.80-1",
		rpmBin + " -q --qf %{VERSION} firefox-esr": "128.5.0",
	}}
	s.Run = r.run
	got := byID(Audit(context.Background(), s))
	if fs := got["browser.chrome"]; len(fs) != 1 || fs[0].Status != finding.Unknown || fs[0].Version != "131.0.6778.85" {
		t.Errorf("chrome %+v", fs)
	}
	if _, ok := got["browser.edge"]; ok {
		t.Errorf("edge in state rc reported: %+v", got["browser.edge"])
	}
	var ff []string
	for _, f := range got["browser.firefox"] {
		ff = append(ff, f.Version+"="+string(f.Status))
	}
	wantFF := "1snap1=unknown 128.5.0=unprotected 140.0=unknown"
	if strings.Join(ff, " ") != wantFF {
		t.Errorf("firefox %v, want %s", ff, wantFF)
	}
	if fs := got["browser.chromium"]; len(fs) != 1 || fs[0].Status != finding.Unknown || !strings.Contains(fs[0].Detail, "no sourced mapping") {
		t.Errorf("chromium %+v", fs)
	}
}

// The ubuntu-latest runner (CI run 47132938816) has one Firefox that dpkg
// and application.ini both report; it is one finding.
func TestLinuxUbuntuFirefoxOneFinding(t *testing.T) {
	root := t.TempDir()
	s := System{GOOS: "linux", Root: root, Home: "/home/u", Getenv: env(nil)}
	write(t, s.path("/usr/lib/firefox/application.ini"), "[App]\nVendor=Mozilla\nName=Firefox\nVersion=161.0\n")
	write(t, s.path(dpkgQuery), "")
	q := dpkgQuery + " -W -f=${db:Status-Abbrev} ${Version} "
	s.Run = (&recorder{out: map[string]string{
		q + "firefox":               "ii  161.0+build1-0ubuntu0.26.04.1~mt1",
		q + "google-chrome-stable":  "ii  158.0.8127.88-1",
		q + "microsoft-edge-stable": "ii  158.0.4370.45-1",
	}}).run
	got := byID(Audit(context.Background(), s))
	ff := got["browser.firefox"]
	if len(ff) != 1 || ff[0].Version != "161.0" || ff[0].Status != finding.Unknown ||
		!strings.Contains(ff[0].Evidence, "161.0+build1-0ubuntu0.26.04.1~mt1") || !strings.Contains(ff[0].Evidence, "application.ini") ||
		ff[0].Client != s.path("/usr/lib/firefox") {
		t.Errorf("firefox %+v", ff)
	}
	for _, id := range []string{"browser.chrome", "browser.edge"} {
		if f := got[id]; len(f) != 1 || f[0].Status != finding.Unknown {
			t.Errorf("%s %+v", id, f)
		}
	}
}

func TestWindows(t *testing.T) {
	root := t.TempDir()
	e := map[string]string{
		"SystemRoot": `C:\Windows`, "ProgramFiles": "/pf", "ProgramFiles(x86)": "/pf86", "LOCALAPPDATA": "/local",
	}
	s := System{GOOS: "windows", Root: root, Home: "/home", Getenv: env(e)}
	write(t, s.path("/pf/Google/Chrome/Application/chrome.exe"), "")
	write(t, s.path("/pf/Google/Chrome/Application/131.0.6778.86/x"), "")
	write(t, s.path("/pf/Google/Chrome/Application/131.0.6778.9/x"), "")
	write(t, s.path("/pf86/Microsoft/Edge/Application/msedge.exe"), "")
	write(t, s.path("/pf86/Microsoft/Edge/Application/130.0.2849.80/x"), "")
	write(t, s.path("/pf/Mozilla Firefox/firefox.exe"), "")
	write(t, s.path("/pf/Mozilla Firefox/application.ini"), "[App]\r\nVersion=134.0.2\r\n")
	write(t, s.path("/local/Vivaldi/Application/vivaldi.exe"), "")
	reg := map[string]string{
		`HKLM\SOFTWARE\WOW6432Node\Google\Update\Clients\` + chromeGUID + ` pv`: "131.0.6778.86",
		`HKLM\SOFTWARE\Mozilla\Mozilla Firefox CurrentVersion`:                  "134.0.2 (x64 en-US)",
	}
	s.RegRead = func(key, value string) (string, error) {
		if v, ok := reg[key+" "+value]; ok {
			return v, nil
		}
		return "", errors.New("The system cannot find the file specified.")
	}
	s.Run = (&recorder{}).run
	got := byID(Audit(context.Background(), s))
	c := got["browser.chrome"]
	if len(c) != 1 || c[0].Version != "131.0.6778.86" || c[0].Status != finding.Unknown ||
		!strings.Contains(c[0].Evidence, "registry HKLM\\SOFTWARE\\WOW6432Node\\Google\\Update\\Clients\\"+chromeGUID+" value pv") || !strings.Contains(c[0].Evidence, "version-named directory") || !strings.HasSuffix(c[0].Client, "chrome.exe") {
		t.Errorf("chrome %+v", c)
	}
	if ed := got["browser.edge"]; len(ed) != 1 || ed[0].Status != finding.Unprotected || ed[0].Version != "130.0.2849.80" {
		t.Errorf("edge %+v", ed)
	}
	if ff := got["browser.firefox"]; len(ff) != 1 || ff[0].Version != "134.0.2" || ff[0].Status != finding.Unknown || !strings.Contains(ff[0].Detail, "HTTP/3") {
		t.Errorf("firefox %+v", ff)
	}
	if v := got["browser.vivaldi"]; len(v) != 1 || v[0].Status != finding.Unknown || v[0].Version != "" {
		t.Errorf("vivaldi %+v", v)
	}
}

// A network or relative install root is not looked in and is named in
// every finding, even where a browser would be found under the test root.
func TestWindowsNetworkRoot(t *testing.T) {
	root := t.TempDir()
	e := map[string]string{"ProgramFiles": "/pf", "ProgramFiles(x86)": `\\server\share`, "LOCALAPPDATA": "//server/local"}
	s := System{GOOS: "windows", Root: root, Home: "/home", Getenv: env(e), Run: (&recorder{}).run}
	write(t, s.path("/pf/Mozilla Firefox/firefox.exe"), "")
	write(t, s.path("/pf/Mozilla Firefox/application.ini"), "[App]\r\nVersion=134.0.2\r\n")
	write(t, s.path("/server/local/BraveSoftware/Brave-Browser/Application/brave.exe"), "")
	write(t, s.path("/server/share/Microsoft/Edge/Application/msedge.exe"), "")
	fs := Audit(context.Background(), s)
	got := byID(fs)
	if len(fs) != 1 || len(got["browser.firefox"]) != 1 {
		t.Fatalf("%+v", fs)
	}
	for _, want := range []string{
		`ProgramFiles(x86) (\\server\share) is a network path, which audit does not open`,
		"LOCALAPPDATA (//server/local) is a network path",
	} {
		if !strings.Contains(fs[0].Detail, want) || strings.Count(fs[0].Detail, want) != 1 {
			t.Errorf("detail %q lacks %q", fs[0].Detail, want)
		}
	}
	e = map[string]string{"LOCALAPPDATA": "local"}
	s = System{GOOS: "windows", Root: root, Home: "/home", Getenv: env(e), Run: (&recorder{}).run}
	write(t, s.path("local/BraveSoftware/Brave-Browser/Application/brave.exe"), "")
	if fs := Audit(context.Background(), s); len(fs) != 1 || fs[0].ID != "browser.none" || !strings.Contains(fs[0].Detail, "LOCALAPPDATA (local) is not an absolute path") {
		t.Fatalf("relative: %+v", fs)
	}
}

func TestNothingFound(t *testing.T) {
	for _, goos := range []string{"darwin", "linux", "windows", "freebsd"} {
		s := System{GOOS: goos, Root: t.TempDir(), Home: "/h", Getenv: env(map[string]string{"SystemRoot": `C:\Windows`}), Run: (&recorder{}).run}
		fs := Audit(context.Background(), s)
		if len(fs) != 1 || fs[0].ID != "browser.none" || fs[0].Status != finding.Unknown {
			t.Errorf("%s: %+v", goos, fs)
		}
		// No browser found is a blind spot, never an observation: the
		// finding stays counted on every system.
		if fs[0].Absent {
			t.Errorf("%s: browser.none is absent", goos)
		}
	}
	// Not even when Windows has the registry and every directory variable.
	e := map[string]string{"SystemRoot": `C:\Windows`, "ProgramFiles": "/pf", "ProgramFiles(x86)": "/pf86", "LOCALAPPDATA": "/l"}
	reg := func(string, string) (string, error) { return "", errors.New("absent") }
	s := System{GOOS: "windows", Root: t.TempDir(), Home: "/h", Getenv: env(e), Run: (&recorder{}).run, RegRead: reg}
	if fs := Audit(context.Background(), s); len(fs) != 1 || fs[0].Absent {
		t.Errorf("windows, all looked at: %+v", fs)
	}
	// Nor on Linux with dpkg-query and rpm present and answering "no".
	root := t.TempDir()
	s = System{GOOS: "linux", Root: root, Home: "/h", Getenv: env(nil), Run: (&recorder{}).run}
	write(t, s.path(dpkgQuery), "")
	write(t, s.path(rpmBin), "")
	if fs := Audit(context.Background(), s); len(fs) != 1 || fs[0].Absent {
		t.Errorf("linux, package tools present: %+v", fs)
	}
}

// Every command any system's code path runs is a read-only query on the
// list, and anything else is refused before it runs.
func TestOnlyReadOnlyCommands(t *testing.T) {
	r := &recorder{out: map[string]string{}}
	e := map[string]string{"SystemRoot": `C:\Windows`, "ProgramFiles": "/pf", "LOCALAPPDATA": "/l"}
	for _, goos := range []string{"darwin", "linux", "windows"} {
		root := t.TempDir()
		s := System{GOOS: goos, Root: root, Home: "/h", Getenv: env(e), Run: r.run,
			RegRead: func(string, string) (string, error) { return "", errors.New("absent") }}
		write(t, s.path(dpkgQuery), "")
		write(t, s.path(rpmBin), "")
		write(t, s.path("/Applications/Safari.app/Contents/Info.plist"), "bplist00")
		write(t, s.path("/System/Library/CoreServices/SystemVersion.plist"), "bplist00")
		Audit(context.Background(), s)
	}
	if len(r.calls) == 0 {
		t.Fatal("no command recorded")
	}
	seen := map[string]bool{}
	for _, c := range r.calls {
		if !readOnlyCommand(c[0], c[1:]) {
			t.Errorf("ran %q", c)
		}
		seen[filepath.Base(strings.ReplaceAll(c[0], `\`, "/"))] = true
	}
	// plutil is refused on a Windows host (see TestDarwin), so it runs
	// only elsewhere.
	want := []string{"dpkg-query", "rpm"}
	if runtime.GOOS != "windows" {
		want = append(want, "plutil")
	} else if seen["plutil"] {
		t.Error("plutil ran on a Windows host")
	}
	for _, n := range want {
		if !seen[n] {
			t.Errorf("%s never ran; seen %v", n, seen)
		}
	}
	for _, bad := range [][]string{
		{"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "--version"},
		{"google-chrome", "--version"}, {"firefox", "-v"},
		{plutil, "-replace", "x", "-string", "y", "f"}, {plutil, "-extract", "k", "raw", "f"},
		{`C:\Windows\System32\reg.exe`, "add", `HKCU\x`, "/v"}, {"rpm", "-e", "x", "y"},
		{"dpkg-query", "--purge", "-f=", "x"}, {"sh", "-c", "true"},
		{"dpkg-query", "-W", "-f=${Version}", "firefox"}, {"rpm", "-q", "--qf", "%{VERSION}", "firefox"},
		{"usr/bin/dpkg-query", "-W", "-f=${Version}", "firefox"}, {"/tmp/bin/dpkg-query", "-W", "-f=${Version}", "firefox"},
		{`C:\attacker\System32\reg.exe`, "query", `HKLM\SOFTWARE\x`, "/v", "pv"},
		{`C:\Windows\System32\reg.exe`, "query", `HKLM\SOFTWARE\x`, "/v", "pv"},
	} {
		s := System{Run: func(context.Context, string, ...string) ([]byte, error) {
			t.Fatalf("refused command %q reached Run", bad)
			return nil, nil
		}}
		if _, err := s.run(context.Background(), bad[0], bad[1:]...); !errors.Is(err, errRefused) {
			t.Errorf("%q not refused", bad)
		}
	}
}

func TestMajor(t *testing.T) {
	for v, want := range map[string]int{
		"130.0.6723.92": 130, "131.0.6778.86": 131, "131": -1, "132.0": 132, "128.5.0esr": 128, "135.0b3": 135,
		"26.0": 26, "15.7.2": 15, "": -1, "1snap1": -1, "abc": -1, "131.0 (x64)": -1, "v131.0": -1, "131..0": -1, "99999.0": -1,
		"0000.0": -1, "0.9": -1, "007.1": -1, "0131.0": -1, "1.0": 1, "9999.0": 9999,
	} {
		if got := major(v); got != want {
			t.Errorf("major(%q) = %d, want %d", v, got, want)
		}
	}
}

func TestThresholdBoundaries(t *testing.T) {
	cases := []struct {
		key, version string
		want         finding.Status
	}{
		{"chrome", "130.0.6723.116", finding.Unprotected}, {"chrome", "131.0.6778.85", finding.Unknown},
		{"chrome", "123.0.1.1", finding.Unprotected},
		{"edge", "130.0.2849.80", finding.Unprotected}, {"edge", "131.0.2903.48", finding.Unknown},
		{"firefox", "131.0.3", finding.Unprotected}, {"firefox", "132.0", finding.Unknown},
		{"firefox", "134.0", finding.Unknown}, {"firefox", "135.0", finding.Unknown},
		{"brave", "1.0.0.0", finding.Unknown}, {"opera", "100.0", finding.Unknown},
		{"chrome", "garbage", finding.Unknown}, {"firefox", "", finding.Unknown},
		{"firefox", "0000.0", finding.Unknown}, {"firefox", "0.9", finding.Unknown}, {"firefox", "007.1", finding.Unknown},
		{"chrome", "0130.0.1.1", finding.Unknown},
	}
	for _, c := range cases {
		f := judge(install{key: c.key, version: c.version, from: "test"})
		if f.Status != c.want {
			t.Errorf("%s %s: %s, want %s (%s)", c.key, c.version, f.Status, c.want, f.Detail)
		}
		if f.Status == finding.Unprotected && f.Evidence == "" {
			t.Errorf("%s %s: unprotected without evidence", c.key, c.version)
		}
	}
	if d := judge(install{key: "firefox", version: "133.0"}).Detail; !strings.Contains(d, "HTTP/3") {
		t.Errorf("firefox 133 detail %q", d)
	}
	if d := judge(install{key: "firefox", version: "135.0"}).Detail; strings.Contains(d, "HTTP/3") {
		t.Errorf("firefox 135 detail %q", d)
	}
}

// No table row and no version ever gives protected or capable.
func TestNeverProtected(t *testing.T) {
	for _, b := range browserTable {
		if b.Threshold > 0 && b.Source == "" {
			t.Errorf("%s has a threshold without a source", b.Key)
		}
		for m := 0; m <= 400; m++ {
			for _, v := range []string{"", ".0", ".0.1.2", ".0esr", "x"} {
				ver := strconv.Itoa(m) + v
				if f := judge(install{key: b.Key, version: ver}); f.Status == finding.Protected || f.Status == finding.Capable {
					t.Fatalf("%s %s: %s", b.Key, ver, f.Status)
				}
			}
		}
	}
}

func TestHelpers(t *testing.T) {
	for in, want := range map[string]string{
		"1:131.0.6778.85-1ubuntu1":          "131.0.6778.85",
		"161.0+build1-0ubuntu0.26.04.1~mt1": "161.0",
		"153.8.0esr-1~deb13u1":              "153.8.0esr",
		"156.0.8078.114-1~deb13u1":          "156.0.8078.114",
		"158.0.8127.88-1":                   "158.0.8127.88",
		"1:1snap1-0ubuntu5":                 "1snap1",
		"2.3+really2.2-1":                   "2.3+really2.2",
		"161.0~b1-1":                        "161.0",
		"131.0.6778.85":                     "131.0.6778.85",
		"x:131.0-1":                         "x:131.0-1",
	} {
		if got := debianUpstream(in); got != want {
			t.Errorf("debianUpstream(%q) = %q, want %q", in, got, want)
		}
	}
	if v := snapUpstream("133.0-1"); v != "133.0" {
		t.Errorf("snapUpstream %q", v)
	}
	if _, err := xmlPlistString([]byte(plistXML("A", "b")), "CFBundleShortVersionString"); err == nil {
		t.Error("nested dict key leaked to the top level")
	}
	if !lessVersion("131.0.6778.9", "131.0.6778.86") || lessVersion("131.1.0.0", "131.0.9.9") {
		t.Error("lessVersion")
	}
}

// With programs named dpkg-query and rpm first on PATH that would write a
// marker file, the real runner still runs neither: it names only fixed
// absolute paths and passes no PATH on.
func TestFakePATHProgramsNeverRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts on PATH do not run on Windows")
	}
	bin := t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran")
	for _, name := range []string{"dpkg-query", "rpm", "plutil", "reg.exe", "reg"} {
		script := "#!/bin/sh\necho ran >> '" + marker + "'\n"
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("SystemRoot", bin)
	for _, goos := range []string{"linux", "darwin", "windows"} {
		s := Real()
		s.GOOS = goos
		s.Root = t.TempDir()
		write(t, s.path(dpkgQuery), "")
		write(t, s.path(rpmBin), "")
		write(t, s.path("/Applications/Safari.app/Contents/Info.plist"), "bplist00")
		Audit(context.Background(), s)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a program from PATH ran")
	}
	// A bare name never reaches exec, even through the real runner.
	if _, err := Real().Run(context.Background(), "dpkg-query", "-W", "-f=x", "y"); !errors.Is(err, machine.ErrNotAbsolute) {
		t.Errorf("bare name: %v", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("bare dpkg-query ran from PATH")
	}
}

// An empty or relative home is not joined: ~/Applications and the user
// Flatpak would be read from the working directory (under Root here).
func TestHomeNotAbsolute(t *testing.T) {
	for _, home := range []string{"", "Users/u", "./u"} {
		s := System{GOOS: "darwin", Root: t.TempDir(), Home: home, Getenv: env(nil), Run: (&recorder{}).run}
		// With an empty home the join is /Applications itself in this
		// test, so only the note is checked.
		if home != "" {
			write(t, s.path(home, "Applications/Firefox.app/Contents/Info.plist"), plistXML("CFBundleShortVersionString", "133.0"))
		}
		fs := Audit(context.Background(), s)
		if len(fs) != 1 || fs[0].ID != "browser.none" || !strings.Contains(fs[0].Detail, "~/Applications was not looked in, since the home directory") {
			t.Errorf("darwin %q: %+v", home, fs)
		}

		s.GOOS, s.Root = "linux", t.TempDir()
		write(t, s.path(home, ".local/share/flatpak/app/org.mozilla.firefox/current/active/files/lib/firefox/application.ini"), "[App]\nVersion=140.0\n")
		fs = Audit(context.Background(), s)
		if len(fs) != 1 || fs[0].ID != "browser.none" || !strings.Contains(fs[0].Detail, "/.local/share/flatpak/app/org.mozilla.firefox/current/active/files/lib/firefox was not looked in, since the home directory") {
			t.Errorf("linux %q: %+v", home, fs)
		}
	}
}
