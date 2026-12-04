package agecheck

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/guide"
	"github.com/afsharid/pqcheck/internal/machine"
)

// Test identity lines are built from parts and carry short bodies that are
// not valid Bech32, so no secret scanner takes them for keys and no line
// is a usable identity.
var (
	secret = "AGE-SECRET" + "-KEY-"
	pqLine = secret + "PQ-1" + "TESTBODYPQ"
	xLine  = secret + "1" + "TESTBODYX"
	plLine = "AGE-PLUGIN-" + "YUBIKEY-1" + "TESTBODY"
	bodies = regexp.MustCompile(`TESTBODY`)
)

func write(t *testing.T, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func newSys(t *testing.T, goos string, env map[string]string, calls *[]string) machine.System {
	return machine.System{
		GOOS: goos, Root: t.TempDir(), Home: "/home/u",
		Getenv: func(k string) string { return env[k] },
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			*calls = append(*calls, filepath.ToSlash(name)+" "+strings.Join(args, " "))
			return []byte("v1.4.0\n"), nil
		},
	}
}

func one(t *testing.T, s machine.System) finding.Finding {
	t.Helper()
	fs := Audit(context.Background(), s)
	if len(fs) != 1 {
		t.Fatalf("%d findings", len(fs))
	}
	f := fs[0]
	if f.ID != ID || f.Title != Title {
		t.Fatalf("%+v", f)
	}
	if (f.Status == finding.Unknown) != (f.Evidence == "") {
		t.Fatalf("status %s with evidence %q", f.Status, f.Evidence)
	}
	if f.Status != finding.Protected && !strings.HasSuffix(f.Fix, guide.URL("age")) {
		t.Fatalf("fix %q", f.Fix)
	}
	if all := f.Evidence + f.Detail + f.Fix + f.Version + f.Client; bodies.MatchString(all) || strings.Contains(all, secret) {
		t.Fatalf("key material in the finding: %+v", f)
	}
	// Paths are compared with forward slashes, as written in these tests.
	f.Evidence, f.Detail, f.Client = filepath.ToSlash(f.Evidence), filepath.ToSlash(f.Detail), filepath.ToSlash(f.Client)
	return f
}

const sopsLinux = "/home/u/.config/sops/age/keys.txt"

func TestAudit(t *testing.T) {
	comment := "# created: 2026-12-03T00:00:00Z\n# public key: age1pq1x\n"
	cases := []struct {
		name     string
		file     string
		want     finding.Status
		evidence string
	}{
		{"one hybrid", comment + pqLine + "\n", finding.Protected, sopsLinux + ": 1 identities: 1 post-quantum hybrid"},
		{"two hybrid, CRLF", pqLine + "\r\n\r\n" + pqLine + "\r\n", finding.Protected, "2 identities: 2 post-quantum hybrid"},
		{"one X25519", comment + xLine + "\n", finding.Unprotected, "1 identities: 1 X25519"},
		{"mixed", pqLine + "\n" + xLine + "\n", finding.Unprotected, "2 identities: 1 post-quantum hybrid (ML-KEM-768 + X25519), 1 X25519"},
		{"plugin only", plLine + "\n", finding.Unknown, ""},
		{"hybrid and plugin", pqLine + "\n" + plLine + "\n", finding.Unknown, ""},
		{"lowercase is not an identity", strings.ToLower(pqLine) + "\n", finding.Unknown, ""},
		{"indented is not an identity", " " + pqLine + "\n", finding.Unknown, ""},
		{"comments only", comment, finding.Unknown, ""},
		{"encrypted", "age-encryption.org/v1\n-> scrypt x\n", finding.Unknown, ""},
		{"armored", "\n  -----BEGIN AGE ENCRYPTED FILE-----\nYWdl\n", finding.Unknown, ""},
		{"SSH key", "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n", finding.Unknown, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var calls []string
			s := newSys(t, "linux", nil, &calls)
			write(t, s.Path(sopsLinux), c.file)
			f := one(t, s)
			if f.Status != c.want || !strings.Contains(f.Evidence, c.evidence) {
				t.Fatalf("%s: %+v", f.Status, f)
			}
			if len(calls) != 0 {
				t.Fatalf("ran %q with no age on PATH", calls)
			}
		})
	}
}

func TestNothingFound(t *testing.T) {
	var calls []string
	f := one(t, newSys(t, "linux", nil, &calls))
	if f.Status != finding.Unknown || !strings.Contains(f.Detail, "no age executable on PATH") || !strings.Contains(f.Detail, "no "+sopsLinux) {
		t.Fatalf("%+v", f)
	}
	// PATH is not set: no observation that age is absent.
	if f.Absent {
		t.Fatalf("absent with PATH unset: %+v", f)
	}
}

// Absent needs no age on an absolute PATH and no file in any location; a
// file without identities, an unreadable location or an age binary is an
// observation of something there.
func TestAbsent(t *testing.T) {
	path := map[string]string{"PATH": "/usr/bin:/bin"}
	for _, c := range []struct {
		name  string
		home  string
		setup func(machine.System)
		want  bool
	}{
		{"nothing", "/home/u", func(machine.System) {}, true},
		{"empty identity file", "/home/u", func(s machine.System) { write(t, s.Path(sopsLinux), "# none\n") }, false},
		{"encrypted file", "/home/u", func(s machine.System) { write(t, s.Path(sopsLinux), "age-encryption.org/v1\n") }, false},
		{"relative home", "home/u", func(machine.System) {}, false},
		{"age binary", "/home/u", func(s machine.System) { write(t, s.Path("/bin/age"), "x") }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var calls []string
			s := newSys(t, "linux", path, &calls)
			s.Home = c.home
			c.setup(s)
			if c.name == "age binary" {
				os.Chmod(s.Path("/bin/age"), 0o755)
			}
			if f := one(t, s); f.Status != finding.Unknown || f.Absent != c.want {
				t.Fatalf("absent %v, want %v: %+v", f.Absent, c.want, f)
			}
		})
	}
}

func TestLocations(t *testing.T) {
	cases := []struct {
		goos string
		env  map[string]string
		file string
	}{
		{"linux", map[string]string{"XDG_CONFIG_HOME": "/xdg"}, "/xdg/sops/age/keys.txt"},
		{"darwin", nil, "/home/u/Library/Application Support/sops/age/keys.txt"},
		{"darwin", map[string]string{"XDG_CONFIG_HOME": "/xdg"}, "/xdg/sops/age/keys.txt"},
		{"windows", map[string]string{"APPDATA": "/appdata"}, "/appdata/sops/age/keys.txt"},
		{"linux", map[string]string{"SOPS_AGE_KEY_FILE": "/k/keys.txt"}, "/k/keys.txt"},
		{"linux", nil, "/home/u/.passage/identities"},
		{"darwin", map[string]string{"PASSAGE_IDENTITIES_FILE": "/p/ids"}, "/p/ids"},
	}
	for _, c := range cases {
		var calls []string
		s := newSys(t, c.goos, c.env, &calls)
		write(t, s.Path(c.file), pqLine+"\n")
		if f := one(t, s); f.Status != finding.Protected || !strings.Contains(f.Evidence, c.file+": 1 identities") {
			t.Errorf("%s %v: %+v", c.goos, c.env, f)
		}
	}
	// A relative variable is not followed, and the result stays unknown.
	var calls []string
	s := newSys(t, "linux", map[string]string{"SOPS_AGE_KEY_FILE": "keys.txt", "XDG_CONFIG_HOME": "rel"}, &calls)
	write(t, s.Path("keys.txt"), xLine+"\n")
	if f := one(t, s); f.Status != finding.Unknown || !strings.Contains(f.Detail, "SOPS_AGE_KEY_FILE is not an absolute path") {
		t.Fatalf("%+v", f)
	}
}

// The same file named twice is read once: the same spelling (which on a
// Windows host is another spelling, since the default is joined with back
// slashes), a "." element, a doubled slash or a symlink to it.
func TestSameFileOnce(t *testing.T) {
	cases := map[string]string{
		"same spelling": sopsLinux,
		"dot element":   "/home/u/./.config/sops/age/keys.txt",
		"double slash":  "/home/u//.config/sops/age/keys.txt",
	}
	if runtime.GOOS != "windows" {
		cases["symlink"] = "/k/link.txt"
	}
	for name, env := range cases {
		var calls []string
		s := newSys(t, "linux", map[string]string{"SOPS_AGE_KEY_FILE": env}, &calls)
		write(t, s.Path(sopsLinux), pqLine+"\n")
		if name == "symlink" {
			os.MkdirAll(s.Path("/k"), 0o700)
			if err := os.Symlink(s.Path(sopsLinux), s.Path(env)); err != nil {
				t.Fatal(err)
			}
		}
		f := one(t, s)
		if f.Status != finding.Protected || strings.Count(f.Evidence, "1 identities") != 1 {
			t.Errorf("%s: %+v", name, f)
		}
	}
	// Two files with the same content are two files.
	var calls []string
	s := newSys(t, "linux", map[string]string{"SOPS_AGE_KEY_FILE": "/k/keys.txt"}, &calls)
	write(t, s.Path(sopsLinux), pqLine+"\n")
	write(t, s.Path("/k/keys.txt"), pqLine+"\n")
	if f := one(t, s); strings.Count(f.Evidence, "1 identities") != 2 {
		t.Errorf("two files: %+v", f)
	}
}

// On Windows a variable or a home that is a network path is not opened;
// the file it names is not judged, so the result is unknown even when the
// files that were read are all hybrid.
func TestNetworkPathWindows(t *testing.T) {
	for _, c := range []struct {
		env        map[string]string
		home, file string
		want       string
	}{
		{map[string]string{"APPDATA": "//server/share/ad"}, "/home/u", "//server/share/ad/sops/age/keys.txt", "APPDATA (//server/share/ad) is a network path"},
		{map[string]string{"APPDATA": "/ad", "SOPS_AGE_KEY_FILE": `\\server\share\k.txt`}, "/home/u", "/server/share/k.txt", `SOPS_AGE_KEY_FILE (\\server\share\k.txt) is a network path`},
		{map[string]string{"APPDATA": "/ad", "PASSAGE_IDENTITIES_FILE": "//server/p"}, "/home/u", "//server/p", "PASSAGE_IDENTITIES_FILE (//server/p) is a network path"},
		{map[string]string{"APPDATA": "/ad"}, "//server/home", "//server/home/.passage/identities", "the home directory //server/home is a network path"},
	} {
		var calls []string
		s := newSys(t, "windows", c.env, &calls)
		s.Home = c.home
		write(t, s.Path("/ad/sops/age/keys.txt"), pqLine+"\n")
		write(t, s.Path("/home/u/.passage/identities"), pqLine+"\n")
		write(t, s.Path(c.file), pqLine+"\n")
		f := one(t, s)
		// one() gives Detail with forward slashes, so want is compared so.
		if f.Status != finding.Unknown || !strings.Contains(f.Detail, filepath.ToSlash(c.want)+", which audit does not open") || strings.Contains(f.Detail, "server/share/ad/sops") {
			t.Errorf("%v: %+v", c.env, f)
		}
	}
}

func TestAcrossFiles(t *testing.T) {
	var calls []string
	s := newSys(t, "linux", nil, &calls)
	write(t, s.Path(sopsLinux), pqLine+"\n")
	write(t, s.Path("/home/u/.passage/identities"), xLine+"\n")
	if f := one(t, s); f.Status != finding.Unprotected || !strings.Contains(f.Evidence, "/home/u/.passage/identities: 1 identities: 1 X25519") {
		t.Fatalf("%+v", f)
	}
	// An unreadable file next to a hybrid one leaves the result unknown.
	s = newSys(t, "linux", nil, &calls)
	write(t, s.Path(sopsLinux), pqLine+"\n")
	os.MkdirAll(s.Path("/home/u/.passage/identities"), 0o700)
	if f := one(t, s); f.Status != finding.Unknown || !strings.Contains(f.Detail, "could not be read") || !strings.Contains(f.Detail, "read: "+sopsLinux) {
		t.Fatalf("%+v", f)
	}
	// A file larger than the cap is not judged.
	s = newSys(t, "linux", nil, &calls)
	write(t, s.Path(sopsLinux), strings.Repeat("#\n", maxFile))
	if f := one(t, s); f.Status != finding.Unknown || !strings.Contains(f.Detail, "could not be read") {
		t.Fatalf("%+v", f)
	}
}

func TestVersion(t *testing.T) {
	var calls []string
	s := newSys(t, "linux", map[string]string{"PATH": "/usr/bin:relative:/opt/age"}, &calls)
	for _, d := range []string{"/usr/bin", "/opt/age"} {
		write(t, s.Path(d, "age"), "")
		os.Chmod(s.Path(d, "age"), 0o755)
	}
	f := one(t, s)
	if f.Client != "/usr/bin/age" || f.Version != "v1.4.0" || !strings.Contains(f.Detail, "also on PATH: /opt/age/age (v1.4.0)") {
		t.Fatalf("%+v", f)
	}
	if strings.Join(calls, "|") != "/usr/bin/age --version|/opt/age/age --version" {
		t.Fatalf("ran %q", calls)
	}
	if f.Status != finding.Unknown {
		t.Fatalf("a version alone judged: %+v", f)
	}
}

func TestRunRefuses(t *testing.T) {
	var calls []string
	s := newSys(t, "linux", nil, &calls)
	for _, c := range [][]string{
		{"/usr/bin/age", "-d", "-i", "/k"}, {"/usr/bin/age", "--version", "-i"}, {"/usr/bin/age"},
		{"/usr/bin/age-keygen", "--version"}, {"/usr/bin/age-keygen", "-y"}, {"/usr/bin/agent", "--version"},
		{"/usr/bin/sh", "--version"},
	} {
		if _, err := run(context.Background(), s, c[0], c[1:]...); !errors.Is(err, errRefused) {
			t.Errorf("%q not refused", c)
		}
	}
	if len(calls) != 0 {
		t.Fatalf("ran %q", calls)
	}
	if _, err := run(context.Background(), s, "/usr/bin/age", "--version"); err != nil || len(calls) != 1 {
		t.Fatal(err, calls)
	}
	w := newSys(t, "windows", nil, &calls)
	if _, err := run(context.Background(), w, `C:\Program Files\age\age.exe`, "--version"); err != nil {
		t.Fatal(err)
	}
}

func TestClassifyKeepsNoText(t *testing.T) {
	c := classify([]byte("#c\n\n" + pqLine + "\n" + xLine + "\nother\n" + plLine))
	if c.by[hybrid] != 1 || c.by[x25519] != 1 || c.by[plugin] != 1 || c.other != 1 {
		t.Fatalf("%+v", c)
	}
	if got := c.String(); got != "4 identities: 1 post-quantum hybrid (ML-KEM-768 + X25519), 1 X25519, 1 plugin, 1 of another type" {
		t.Fatal(got)
	}
}

// An empty or relative home is not joined to the defaults: the files would
// be read from the working directory. Hybrid identities wait where a
// relative join would land (under Root in tests), so a finding that read
// them would be protected.
func TestHomeNotAbsolute(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		for _, home := range []string{"", "home/u", "."} {
			var calls []string
			s := newSys(t, goos, map[string]string{"APPDATA": "/ad"}, &calls)
			s.Home = home
			write(t, s.Path("/ad/sops/age/keys.txt"), pqLine+"\n")
			for _, rel := range []string{".config/sops/age/keys.txt", "Library/Application Support/sops/age/keys.txt", ".passage/identities"} {
				write(t, s.Path(home, rel), pqLine+"\n")
			}
			f := one(t, s)
			if f.Status != finding.Unknown || !strings.Contains(f.Detail, "the home directory") {
				t.Errorf("%s %q: %+v", goos, home, f)
			}
		}
	}
	// With every location named by an absolute variable the home is not
	// needed.
	for _, goos := range []string{"linux", "darwin"} {
		var calls []string
		s := newSys(t, goos, map[string]string{"XDG_CONFIG_HOME": "/x", "PASSAGE_IDENTITIES_FILE": "/p", "PASSAGE_DIR": "/s"}, &calls)
		s.Home = ""
		write(t, s.Path("/x/sops/age/keys.txt"), pqLine+"\n")
		write(t, s.Path("/p"), pqLine+"\n")
		if f := one(t, s); f.Status != finding.Protected {
			t.Errorf("%s: %+v", goos, f)
		}
	}
}
