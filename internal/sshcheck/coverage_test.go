package sshcheck

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
)

// probeBody is the configuration of the bd1f658 report: real ssh gives
// real hosts curve25519-sha256 but the probe names mlkem768x25519-sha256.
const probeBody = "Host p*\n    KexAlgorithms mlkem768x25519-sha256\nHost *\n    KexAlgorithms curve25519-sha256\n"

const mlkemG = "kexalgorithms mlkem768x25519-sha256,curve25519-sha256\n"

// fakeAccountHome makes lookupAccountHome return dir, or fail when dir is "".
func fakeAccountHome(t *testing.T, dir string) {
	t.Helper()
	old := lookupAccountHome
	lookupAccountHome = func() (string, error) {
		if dir == "" {
			return "", errors.New("no such account")
		}
		return dir, nil
	}
	t.Cleanup(func() { lookupAccountHome = old })
}

func writeFile(t *testing.T, p, body string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// reportingSSH is a client that logs reading files and prints stdout for -G.
func reportingSSH(t *testing.T, stdout string, files ...string) {
	t.Helper()
	fakeSSHRaw(t, func(args ...string) (string, string, error) {
		if args[0] == "-V" {
			return "", "OpenSSH_fake\n", nil
		}
		e := fakeRelease
		for _, f := range files {
			e += readPrefix + f + "\n"
		}
		return stdout, e + "Pseudo-terminal will not be allocated because stdin is not a terminal.\n", nil
	})
}

func auditOne(t *testing.T, opts Options) finding.Finding {
	t.Helper()
	if opts.Clients == nil {
		opts.Clients = []string{"/fake/bin/ssh"}
	}
	fs := Audit(context.Background(), opts)
	if len(fs) != 1 {
		t.Fatalf("%d findings", len(fs))
	}
	return fs[0]
}

// (1) $HOME is not the account's home: ssh reads the account's file, which
// pqcheck must scan. Before the fix pqcheck scanned $HOME's and said
// protected.
func TestAuditHomeDiffersFromAccount(t *testing.T) {
	account, other := t.TempDir(), t.TempDir()
	cfg := writeFile(t, filepath.Join(account, ".ssh", "config"), probeBody)
	t.Setenv("HOME", other)
	t.Setenv("USERPROFILE", other)
	fakeAccountHome(t, account)
	reportingSSH(t, mlkemG, cfg)
	if f := auditOne(t, Options{}); f.Status != finding.Unknown || !strings.Contains(f.Detail, "probe name") {
		t.Fatalf("got %+v", f)
	}
}

// (2) $HOME is unset.
func TestAuditHomeUnset(t *testing.T) {
	account := t.TempDir()
	cfg := writeFile(t, filepath.Join(account, ".ssh", "config"), probeBody)
	t.Setenv("HOME", "")
	os.Unsetenv("HOME")
	t.Setenv("USERPROFILE", "")
	os.Unsetenv("USERPROFILE")
	fakeAccountHome(t, account)
	reportingSSH(t, mlkemG, cfg)
	if f := auditOne(t, Options{}); f.Status != finding.Unknown || !strings.Contains(f.Detail, "probe name") {
		t.Fatalf("got %+v", f)
	}
}

// The account database fails, so the prescan has no user file; the file
// ssh reports is scanned after the run and still refused.
func TestAuditAccountLookupFailsReportedFileScanned(t *testing.T) {
	dir := t.TempDir()
	cfg := writeFile(t, filepath.Join(dir, ".ssh", "config"), probeBody)
	t.Setenv("HOME", t.TempDir())
	fakeAccountHome(t, "")
	reportingSSH(t, mlkemG, cfg)
	if f := auditOne(t, Options{}); f.Status != finding.Unknown || !strings.Contains(f.Detail, "probe name") {
		t.Fatalf("got %+v", f)
	}
}

// (4) FAKE ssh, run with -F: a client built with another sysconfdir reports
// reading a system file pqcheck's roots do not list.
func TestAuditFakeSSHWithFReportsUnscannedSystemFile(t *testing.T) {
	fakeAccountHome(t, t.TempDir())
	t.Setenv("HOME", t.TempDir())
	sys := t.TempDir()
	cfg := writeFile(t, filepath.Join(t.TempDir(), "user"), "")
	cases := []struct {
		name, body string
		want       finding.Status
		detail     string
	}{
		{"probe pattern", probeBody, finding.Unknown, "probe name"},
		{"match exec", "Match exec \"true\"\n    KexAlgorithms mlkem768x25519-sha256\n", finding.Unknown, "Match exec"},
		{"match criterion", "Match user git\n    KexAlgorithms curve25519-sha256\n", finding.Unknown, "Match criterion"},
		// Scanned and found harmless: the real verdict.
		{"harmless", "Host *\n    KexAlgorithms mlkem768x25519-sha256\n", finding.Capable, "hybrid"},
	}
	for _, c := range cases {
		p := writeFile(t, filepath.Join(sys, strings.ReplaceAll(c.name, " ", "-"), "ssh_config"), c.body)
		reportingSSH(t, mlkemG, cfg, p)
		f := auditOne(t, Options{ConfigFile: cfg})
		if f.Status != c.want || !strings.Contains(f.Detail, c.detail) {
			t.Errorf("%s: got %+v", c.name, f)
		}
	}
}

func TestAuditReportedFileProblems(t *testing.T) {
	fakeAccountHome(t, t.TempDir())
	cfg := writeFile(t, filepath.Join(t.TempDir(), "user"), "")
	long := "/" + strings.Repeat("x", debugPathMax-1)
	for name, files := range map[string][]string{
		"missing":   {cfg, filepath.Join(t.TempDir(), "gone")},
		"cut":       {cfg, long},
		"no user":   {},
		"duplicate": {cfg, cfg, filepath.Join(t.TempDir(), "gone")},
	} {
		reportingSSH(t, mlkemG, files...)
		f := auditOne(t, Options{ConfigFile: cfg})
		if f.Status != finding.Unknown || !strings.Contains(f.Detail, "could not confirm") {
			t.Errorf("%s: got %+v", name, f)
		}
	}
	// The cut path names the problem.
	reportingSSH(t, mlkemG, cfg, long)
	if f := auditOne(t, Options{ConfigFile: cfg}); !strings.Contains(f.Detail, "cut to 200 bytes") {
		t.Errorf("cut: %q", f.Detail)
	}
}

// (b) pqcheck's user file exists but ssh does not report reading it.
func TestAuditUserFileNotReported(t *testing.T) {
	account := t.TempDir()
	cfg := writeFile(t, filepath.Join(account, ".ssh", "config"), "Host *\n    KexAlgorithms mlkem768x25519-sha256\n")
	fakeAccountHome(t, account)
	other := writeFile(t, filepath.Join(t.TempDir(), ".ssh", "config"), "Host *\n    KexAlgorithms mlkem768x25519-sha256\n")
	reportingSSH(t, mlkemG, other)
	f := auditOne(t, Options{})
	if f.Status != finding.Unknown || !strings.Contains(f.Detail, cfg) || !strings.Contains(f.Detail, "does not report reading it") {
		t.Fatalf("got %+v", f)
	}
}

// (6) A machine with no config file at all is understood and judged; a
// log pqcheck cannot read is not.
func TestAuditNoConfigVersusUnreadableLog(t *testing.T) {
	fakeAccountHome(t, t.TempDir())
	t.Setenv("HOME", t.TempDir())
	// Client outside any etc/ssh this test controls: only the real system
	// root is scanned, which may or may not exist; none is reported.
	reportingSSH(t, mlkemG)
	if f := auditOne(t, Options{Clients: []string{filepath.Join(t.TempDir(), "bin", "ssh")}}); f.Status != finding.Capable {
		t.Fatalf("no config files: got %+v", f)
	}
	for name, stderr := range map[string]string{
		"empty":          "",
		"other format":   "ssh: reading /x\n",
		"reading only":   readPrefix + "/x\n",
		"other debug":    "debug1: Running on Linux\n" + readPrefix + "/x\n",
		"debug2 release": "debug2: OpenSSH_fake\n" + readPrefix + "/x\n",
		"indented":       " OpenSSH_fake\n",
		"lower case":     "openssh_fake\n",
	} {
		fakeSSHRaw(t, func(args ...string) (string, string, error) { return mlkemG, stderr, nil })
		f := auditOne(t, Options{Clients: []string{filepath.Join(t.TempDir(), "bin", "ssh")}})
		if f.Status != finding.Unknown || !strings.Contains(f.Detail, "cannot tell which config files") {
			t.Errorf("%s: got %+v", name, f)
		}
	}
}

// (d) A symlinked path counts as the file it points to (macOS
// /etc/ssh/crypto.conf -> crypto/apple.conf).
func TestCoverSymlink(t *testing.T) {
	dir := t.TempDir()
	real := writeFile(t, filepath.Join(dir, "crypto", "apple.conf"), "KexAlgorithms ^ecdh-sha2-nistp256\n")
	link := filepath.Join(dir, "crypto.conf")
	symlinkOrSkip(t, filepath.FromSlash("crypto/apple.conf"), link)
	sc := &scanner{probes: []string{placeholderA}}
	if err := sc.file(real, dir, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := sc.cover(readReport{understood: true, files: []string{link}}, ""); err != nil {
		t.Fatal(err)
	}
	if len(sc.scanned) != 1 {
		t.Fatalf("scanned %d files, want the one file once", len(sc.scanned))
	}
}

// (d) On Windows a path differing in case or separators is the same file.
func TestCoverWindowsSpellings(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows file names only")
	}
	p := writeFile(t, filepath.Join(t.TempDir(), "Ssh", "Ssh_Config"), "Host x\n")
	sc := &scanner{}
	if err := sc.file(p, filepath.Dir(p), 0); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{strings.ToUpper(p), strings.ReplaceAll(p, `\`, "/"), strings.ToLower(strings.ReplaceAll(p, `\`, "/"))} {
		n := len(sc.scanned)
		if _, err := sc.cover(readReport{understood: true, files: []string{v}}, ""); err != nil || len(sc.scanned) != n {
			t.Errorf("%s: err %v, scanned %d -> %d", v, err, n, len(sc.scanned))
		}
	}
}

func TestLocalPathWindowsRules(t *testing.T) {
	old := scanGOOS
	scanGOOS = "windows"
	t.Cleanup(func() { scanGOOS = old })
	t.Setenv("ProgramData", `C:\ProgramData`)
	git := &scanner{sshPath: "C:/Program Files/Git/usr/bin/ssh.exe"}
	builtin := &scanner{sshPath: "C:/Windows/System32/OpenSSH/ssh.exe"}
	for _, c := range []struct {
		sc       *scanner
		in, want string
		ok       bool
	}{
		{builtin, `__PROGRAMDATA__\ssh/ssh_config`, `C:\ProgramData\ssh/ssh_config`, true},
		{builtin, `__programdata__/ssh/ssh_config`, `C:\ProgramData/ssh/ssh_config`, true},
		{builtin, `C:\Users\runneradmin/.ssh/config`, `C:\Users\runneradmin/.ssh/config`, true},
		{builtin, `c:/users/x/.ssh/config`, `c:/users/x/.ssh/config`, true},
		{git, `/c/Users/runneradmin/.ssh/config`, `c:/Users/runneradmin/.ssh/config`, true},
		{git, `/etc/ssh/ssh_config`, filepath.Join("C:/Program Files/Git", filepath.FromSlash("/etc/ssh/ssh_config")), true},
		{builtin, `/etc/ssh/ssh_config`, "", false},
		{git, `/tmp/home/.ssh/config`, "", false},
		{git, `/tmp`, "", false},
		{builtin, `ssh_config`, "", false},
	} {
		got, ok := c.sc.localPath(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("localPath(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
	for _, pd := range []string{"", `\\server\share`, "//server/share", `\\?\C:\ProgramData`, "ProgramData"} {
		t.Setenv("ProgramData", pd)
		if got, ok := builtin.localPath(`__PROGRAMDATA__\ssh/ssh_config`); ok {
			t.Errorf("ProgramData %q: __PROGRAMDATA__ mapped to %q", pd, got)
		}
	}
}

func TestLocalDir(t *testing.T) {
	for _, c := range []struct {
		goos, dir string
		want      bool
	}{
		{"windows", `\\server\share\x`, false},
		{"windows", "//server/share/x", false},
		{"windows", `\\?\C:\x`, false},
		{"windows", `\\.\pipe\x`, false},
		{"windows", `/x`, false},
		{"windows", `C:x`, false},
		{"windows", "x", false},
		{"windows", "", false},
		{"windows", `C:\x`, true},
		{"windows", "c:/x", true},
		{"linux", "/usr/bin", true},
		{"linux", "//usr/bin", true},
		{"linux", "bin", false},
		{"linux", "", false},
	} {
		if got := localDir(c.goos, c.dir); got != c.want {
			t.Errorf("localDir(%s, %q) = %v, want %v", c.goos, c.dir, got, c.want)
		}
	}
}

func TestParseReadReport(t *testing.T) {
	for name, rel := range releaseLines {
		r := parseReadReport(strings.TrimSuffix(rel, "\n") + "\r\n" + readPrefix + "/a\r\n" + readPrefix + "/b\n" + readPrefix + "/a\n")
		if !r.understood || strings.Join(r.files, " ") != "/a /b" {
			t.Errorf("%s: got %+v", name, r)
		}
	}
	// Windows' release starts with OpenSSH_for_Windows_ (version.h).
	if r := parseReadReport("OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2\n"); !r.understood {
		t.Errorf("Windows plain: %+v", r)
	}
	for _, bad := range []string{"", "ssh: x\n", readPrefix + "/a\n", "debug3: OpenSSH_x\n", "xOpenSSH_x\n"} {
		if r := parseReadReport(bad); r.understood {
			t.Errorf("%q understood", bad)
		}
	}
}

// Both release line forms give the real verdict at audit level; probe
// names and a $HOME that is not the account's still give unknown.
func TestAuditBothReleaseForms(t *testing.T) {
	old := fakeRelease
	t.Cleanup(func() { fakeRelease = old })
	for name, rel := range releaseLines {
		fakeRelease = rel
		account := t.TempDir()
		t.Setenv("HOME", t.TempDir())
		fakeAccountHome(t, account)
		client := []string{filepath.Join(t.TempDir(), "bin", "ssh")}

		reportingSSH(t, mlkemG)
		if f := auditOne(t, Options{Clients: client}); f.Status != finding.Capable {
			t.Errorf("%s mlkem: got %+v", name, f)
		}
		reportingSSH(t, "kexalgorithms sntrup761x25519-sha512,curve25519-sha256\n")
		if f := auditOne(t, Options{Clients: client}); f.Status != finding.Capable {
			t.Errorf("%s sntrup: got %+v", name, f)
		}
		reportingSSH(t, "kexalgorithms curve25519-sha256,mlkem768x25519-sha256\n")
		if f := auditOne(t, Options{Clients: client}); f.Status != finding.Unprotected {
			t.Errorf("%s classical: got %+v", name, f)
		}
		cfg := writeFile(t, filepath.Join(account, ".ssh", "config"), probeBody)
		reportingSSH(t, mlkemG, cfg)
		if f := auditOne(t, Options{Clients: client}); f.Status != finding.Unknown || !strings.Contains(f.Detail, "probe name") {
			t.Errorf("%s probe: got %+v", name, f)
		}
		harmless := writeFile(t, filepath.Join(account, ".ssh", "config"), "Host *\n    KexAlgorithms mlkem768x25519-sha256\n")
		other := writeFile(t, filepath.Join(t.TempDir(), ".ssh", "config"), "Host *\n")
		reportingSSH(t, mlkemG, other)
		if f := auditOne(t, Options{Clients: client}); f.Status != finding.Unknown || !strings.Contains(f.Detail, harmless) {
			t.Errorf("%s HOME mismatch: got %+v", name, f)
		}
	}
}

// (5) Regression: Resolve passes -v together with -G, and only then.
func TestResolveUsesVerboseWithG(t *testing.T) {
	fakeAccountHome(t, t.TempDir())
	cfg := writeFile(t, filepath.Join(t.TempDir(), "c"), "")
	fakeSSH(t, func(args ...string) (string, string, error) {
		if args[0] != "-V" {
			if n := len(args); n < 3 || args[n-3] != "-v" || args[n-2] != "-G" {
				t.Errorf("args = %q", args)
			}
		}
		return mlkemG, "", nil
	})
	if f := auditOne(t, Options{ConfigFile: cfg}); f.Status != finding.Capable {
		t.Fatalf("got %+v", f)
	}
}

// The real account database gives an absolute home, independent of $HOME.
func TestLookupAccountHomeIgnoresHOME(t *testing.T) {
	want, err := lookupAccountHome()
	if err != nil {
		t.Skipf("no account entry here: %v", err)
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())
	if got, err := lookupAccountHome(); err != nil || got != want {
		t.Fatalf("with another HOME: %q, %v; want %q", got, err, want)
	}
}

// The release line must come before the first "Reading configuration
// data" line; a log in another order is not one pqcheck knows.
func TestParseReadReportOrder(t *testing.T) {
	for name, rel := range releaseLines {
		if r := parseReadReport(readPrefix + "/a\n" + rel); r.understood {
			t.Errorf("%s after Reading: understood", name)
		}
	}
}

// Fake ssh: a scanned file changes, or is replaced, while ssh -G runs.
// ssh may then have read content the scan never saw.
func TestAuditFakeSSHFileChangesDuringRun(t *testing.T) {
	fakeAccountHome(t, t.TempDir())
	for _, mode := range []string{"content", "replaced"} {
		cfg := writeFile(t, filepath.Join(t.TempDir(), "config"), "Host *\n    KexAlgorithms mlkem768x25519-sha256\n")
		fakeSSHRaw(t, func(args ...string) (string, string, error) {
			if args[0] == "-V" {
				return "", "OpenSSH_fake\n", nil
			}
			switch mode {
			case "content":
				writeFile(t, cfg, "Host *\n    KexAlgorithms mlkem768x25519-sha256\nMatch exec true\n")
			case "replaced":
				tmp := writeFile(t, cfg+".new", "Host *\n    KexAlgorithms mlkem768x25519-sha256\n")
				if err := os.Rename(tmp, cfg); err != nil {
					t.Fatal(err)
				}
			}
			return mlkemG, fakeRelease + readPrefix + cfg + "\n", nil
		})
		// A replaced file is a new file to os.SameFile: the first run's
		// report then names an unscanned file, and the second run another.
		f := auditOne(t, Options{ConfigFile: cfg})
		want := map[string]string{"content": "changed while pqcheck read it", "replaced": "could not confirm"}[mode]
		if f.Status != finding.Unknown || !strings.Contains(f.Detail, want) {
			t.Errorf("%s: got %+v", mode, f)
		}
	}
}

// Fake ssh: the first run reads a file the prescan had not scanned; pqcheck
// scans it and decides from a second run. If that run reads yet another
// new file, the result is unknown.
func TestAuditFakeSSHSecondRun(t *testing.T) {
	fakeAccountHome(t, t.TempDir())
	cfg := writeFile(t, filepath.Join(t.TempDir(), "config"), "")
	extra := writeFile(t, filepath.Join(t.TempDir(), "sys", "ssh_config"), "Host *\n    KexAlgorithms mlkem768x25519-sha256\n")
	another := writeFile(t, filepath.Join(t.TempDir(), "sys2", "ssh_config"), "Host x\n")
	for _, grow := range []bool{false, true} {
		runs := 0
		fakeSSHRaw(t, func(args ...string) (string, string, error) {
			if args[0] == "-V" {
				return "", "OpenSSH_fake\n", nil
			}
			runs++
			e := fakeRelease + readPrefix + cfg + "\n" + readPrefix + extra + "\n"
			if grow && runs%2 == 0 {
				e += readPrefix + another + "\n"
			}
			return mlkemG, e, nil
		})
		f := auditOne(t, Options{ConfigFile: cfg})
		// Two runs per placeholder; a failed first placeholder stops there.
		if want := map[bool]int{false: 4, true: 2}[grow]; runs != want {
			t.Errorf("grow=%v: %d ssh -G runs, want %d", grow, runs, want)
		}
		switch {
		case !grow && f.Status != finding.Capable:
			t.Errorf("second run agrees: got %+v", f)
		case grow && (f.Status != finding.Unknown || !strings.Contains(f.Detail, "second")):
			t.Errorf("second run grows: got %+v", f)
		}
	}
}

// Z3 of round Z, moved from knownhostsmsysdrive_test.go when the
// known_hosts reader it guarded was removed. Git for Windows' ssh prints
// a drive path as /c/...; one with a "..", "." or empty element or a
// backslash was once mapped as it was: /c/../lib/revoked became
// c:/../lib/revoked, which Windows takes for an absolute path. Neither
// the coverage scanner nor anything else maps such a path now.
func TestMSYSDriveUncleanNotMapped(t *testing.T) {
	old := scanGOOS
	scanGOOS = "windows"
	defer func() { scanGOOS = old }()
	for _, p := range []string{
		"/c/../lib/revoked",
		"/c/dir/../x",
		"/c/./x",
		"/c//x",
		`/c/dir\x`,
		"/c/..",
	} {
		if got, ok := (&scanner{}).localPath(p); ok {
			t.Errorf("localPath(%q) = %q, true; want no mapping", p, got)
		}
	}
	// Guards: a clean drive path maps as before.
	for p, want := range map[string]string{
		"/c/Users/me/.ssh/known_hosts": "c:/Users/me/.ssh/known_hosts",
		"/c":                           "c:/",
	} {
		if got, ok := (&scanner{}).localPath(p); !ok || got != want {
			t.Errorf("localPath(%q) = %q, %v; want %q, true", p, got, ok, want)
		}
	}
}

// The MSYS path rules hold on every logged absolute path, not only drive
// forms: an unclean element or a backslash in what MSYS ssh logs maps
// nowhere, and the __PROGRAMDATA__ marker matches only at a path
// boundary. msysRoot takes the client's path with Windows separators, so
// these rules run the same on a POSIX host.
func TestLocalPathMSYSBoundaryAndClean(t *testing.T) {
	old := scanGOOS
	scanGOOS = "windows"
	t.Cleanup(func() { scanGOOS = old })
	t.Setenv("ProgramData", `C:\ProgramData`)
	git := &scanner{sshPath: `C:\Program Files\Git\usr\bin\ssh.exe`}
	gitF := &scanner{sshPath: "C:/Program Files/Git/usr/bin/ssh.exe"}
	builtin := &scanner{sshPath: `C:\Windows\System32\OpenSSH\ssh.exe`}
	for _, c := range []struct {
		sc   *scanner
		in   string
		want string
		ok   bool
	}{
		{builtin, `__PROGRAMDATA__x`, "", false},
		{builtin, `__PROGRAMDATA__x\ssh`, "", false},
		{builtin, `__PROGRAMDATA__`, `C:\ProgramData`, true},
		{gitF, `/etc/ssh/../../tmp/evil`, "", false},
		{gitF, `/./tmp/evil`, "", false},
		{gitF, `/etc/ssh/../../c/Users/x`, "", false},
		{gitF, `//c/Users/x`, "", false},
		{gitF, `/etc/../../../etc/ssh/ssh_config`, "", false},
		{gitF, `/etc/ssh\ssh_config`, "", false},
		{git, `/etc/ssh/ssh_config`, filepath.Join("C:/Program Files/Git", filepath.FromSlash("/etc/ssh/ssh_config")), true},
		{git, `/c/Users/x`, "c:/Users/x", true},
	} {
		if got, ok := c.sc.localPath(c.in); ok != c.ok || (ok && got != c.want) {
			t.Errorf("localPath(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

// Round B-06: a scanned file grown past maxConfigSize while ssh read it
// is a changed file: unchanged() reports the bound the first read used.
func TestUnchangedPastMaxConfigSize(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cfg")
	if err := os.WriteFile(p, []byte("Host *\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sc := &scanner{}
	if err := sc.file(p, "", 0); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(make([]byte, maxConfigSize+1)); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := sc.unchanged(); err == nil {
		t.Fatal("unchanged() returned nil for a file grown past maxConfigSize")
	}
}
