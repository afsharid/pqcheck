package gpgcheck

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/guide"
	"github.com/afsharid/pqcheck/internal/machine"
)

// Listings follow the records gpg 2.2.40, 2.4.7 and 2.5.22 printed with
// listArgs in Docker (docs/FACTS.md, "GnuPG"); fingerprints are left out
// and keygrips are made up.
func grip(c byte) string { return strings.Repeat(string(c), 40) }

func pub(validity, algo, caps, curve string) string {
	return "pub:" + validity + ":255:" + algo + ":0000000000000000:1796331442:::u:::" + caps + ":::::" + curve + ":::0:"
}

func sub(validity, algo, caps, curve string) string {
	return "sub:" + validity + ":255:" + algo + ":0000000000000000:1796331442::::::" + caps + ":::::" + curve + "::"
}

func grp(g ...string) string { return "grp:::::::::" + strings.Join(g, ",") + ":" }

const uid = "uid:-::::1796331442::0000::Alice Example <alice@example.invalid>::::::::::0:"

type fake struct {
	version string
	listing string
	listErr error
	calls   []string
}

func (f *fake) run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, filepath.ToSlash(name)+" "+args[0])
	if len(args) == 1 {
		return []byte(f.version), nil
	}
	return []byte(f.listing), f.listErr
}

// sys makes a system with gpg on PATH, a GnuPG home at /home/u/.gnupg
// holding pubring.kbx and a private key file per grip in own.
func sys(t *testing.T, goos string, f *fake, own ...string) machine.System {
	t.Helper()
	root := t.TempDir()
	name, sep := "gpg", ":"
	if goos == "windows" {
		name, sep = "gpg.exe", ";"
	}
	mk := func(p string) {
		os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mk(filepath.Join(root, "usr", "bin", name))
	home := filepath.Join(root, "home", "u", ".gnupg")
	mk(filepath.Join(home, "pubring.kbx"))
	for _, g := range own {
		mk(filepath.Join(home, "private-keys-v1.d", g+".key"))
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
	if f.Status != finding.Unknown && f.Evidence == "" {
		t.Fatalf("%s without evidence", f.Status)
	}
	if f.Status != finding.Protected && !strings.HasSuffix(f.Fix, guide.URL(guideName)) {
		t.Fatalf("fix %q", f.Fix)
	}
	if all := f.Evidence + f.Detail; strings.Contains(all, "alice") || strings.Contains(all, "Alice") || strings.Contains(all, grip('A')) {
		t.Fatalf("a user ID or keygrip in the finding: %+v", f)
	}
	f.Evidence, f.Detail, f.Client = filepath.ToSlash(f.Evidence), filepath.ToSlash(f.Detail), filepath.ToSlash(f.Client)
	return f
}

const v25 = "gpg (GnuPG) 2.5.22\nlibgcrypt 1.12.4\n"

func TestAudit(t *testing.T) {
	A, B, C, D := grip('A'), grip('B'), grip('C'), grip('D')
	cases := []struct {
		name     string
		listing  []string
		own      []string
		want     finding.Status
		evidence string
	}{
		{"Kyber subkey", []string{"tru:ot:1:1:1:3:1:5", pub("-", "22", "scESC", "ed25519"), "fpr:::::::::X:", grp(A), uid, sub("-", "8", "e", "ky768_cv25519"), grp(B, C)},
			[]string{A, B, C}, finding.Protected, "1 own usable encryption keys: 1 Kyber composite (ML-KEM + ECC) (ky768_cv25519)"},
		{"RFC 9980 subkey", []string{pub("-", "27", "scESC", ""), grp(A), sub("-", "35", "e", ""), grp(B, C)},
			[]string{A, B, C}, finding.Protected, "1 ML-KEM-768 + X25519"},
		{"cv25519 subkey", []string{pub("-", "22", "scESC", "ed25519"), grp(A), uid, sub("-", "18", "e", "cv25519"), grp(B)},
			[]string{A, B}, finding.Unprotected, "1 ECDH (cv25519)"},
		{"RSA primary encrypts", []string{pub("-", "1", "scea", ""), grp(A)},
			[]string{A}, finding.Unprotected, "1 RSA"},
		{"RSA sign only, no encryption key", []string{pub("-", "1", "scSC", ""), grp(A)},
			[]string{A}, finding.Unknown, "0 own usable"},
		{"old ECDH still valid next to Kyber", []string{pub("-", "22", "scESC", "ed25519"), grp(A), sub("-", "18", "e", "cv25519"), grp(B), sub("-", "8", "e", "ky768_cv25519"), grp(C, D)},
			[]string{A, B, C, D}, finding.Unprotected, "2 own usable encryption keys: 1 ECDH (cv25519), 1 Kyber"},
		{"revoked ECDH next to Kyber", []string{pub("-", "22", "scESC", "ed25519"), grp(A), sub("r", "18", "e", "cv25519"), grp(B), sub("-", "8", "e", "ky768_cv25519"), grp(C, D)},
			[]string{A, B, C, D}, finding.Protected, "1 own usable encryption keys: 1 Kyber"},
		{"expired ECDH next to Kyber", []string{pub("-", "22", "scESC", "ed25519"), grp(A), sub("e", "18", "e", "cv25519"), grp(B), sub("-", "8", "e", "ky768_cv25519"), grp(C, D)},
			[]string{A, B, C, D}, finding.Protected, "1 own usable"},
		{"revoked primary", []string{pub("r", "22", "sc", "ed25519"), grp(A), sub("-", "18", "e", "cv25519"), grp(B)},
			[]string{A, B}, finding.Unknown, "0 own usable"},
		{"disabled primary", []string{pub("-", "22", "scESCD", "ed25519"), grp(A), sub("-", "18", "e", "cv25519"), grp(B)},
			[]string{A, B}, finding.Unknown, "0 own usable"},
		{"someone else's ECDH", []string{pub("-", "22", "scESC", "ed25519"), grp(A), sub("-", "18", "e", "cv25519"), grp(B)},
			nil, finding.Unknown, "0 own usable"},
		{"unknown algorithm", []string{pub("-", "22", "scESC", "ed25519"), grp(A), sub("-", "99", "e", ""), grp(B), sub("-", "8", "e", "ky768_cv25519"), grp(C, D)},
			[]string{A, B, C, D}, finding.Unknown, "1 algorithm 99"},
		{"X448 (ID 26, not in openpgpdefs.h)", []string{pub("-", "27", "scESC", ""), grp(A), sub("-", "26", "e", ""), grp(B)},
			[]string{A, B}, finding.Unknown, "1 algorithm 26"},
		{"X25519 (RFC 9580)", []string{pub("-", "27", "scESC", ""), grp(A), sub("-", "25", "e", ""), grp(B)},
			[]string{A, B}, finding.Unprotected, "1 X25519"},
		{"odd curve text", []string{pub("-", "22", "scESC", "ed25519"), grp(A), sub("-", "18", "e", "a b/../c"), grp(B)},
			[]string{A, B}, finding.Unprotected, "1 ECDH (?)"},
		{"no keys", nil, nil, finding.Unknown, "0 own usable"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &fake{version: v25, listing: strings.Join(c.listing, "\n") + "\n"}
			got := one(t, sys(t, "linux", f, c.own...))
			text := got.Evidence + got.Detail
			if got.Status != c.want || !strings.Contains(text, c.evidence) {
				t.Fatalf("%s: %+v", got.Status, got)
			}
			if got.Version != "2.5.22" || got.Client != "/usr/bin/gpg" {
				t.Fatalf("%+v", got)
			}
			if strings.Join(f.calls, "|") != "/usr/bin/gpg --version|/usr/bin/gpg --homedir" {
				t.Fatalf("ran %q", f.calls)
			}
		})
	}
}

func TestUnparsed(t *testing.T) {
	A := grip('A')
	for name, listing := range map[string]string{
		"no grp":            pub("-", "18", "e", "cv25519") + "\n",
		"grp before a key":  grp(A) + "\n" + pub("-", "18", "e", "") + "\n",
		"two grp":           pub("-", "18", "e", "") + "\n" + grp(A) + "\n" + grp(A) + "\n",
		"short grip":        pub("-", "18", "e", "") + "\n" + grp("ABC") + "\n",
		"grip with a slash": pub("-", "18", "e", "") + "\n" + grp("../../../../etc/passwd0000000000000000000") + "\n",
		"short record":      "pub:-:255:18\n" + grp(A) + "\n",
		"algorithm text":    strings.Replace(pub("-", "18", "e", ""), ":18:", ":x:", 1) + "\n" + grp(A) + "\n",
	} {
		f := &fake{version: v25, listing: listing}
		if got := one(t, sys(t, "linux", f, A)); got.Status != finding.Unknown || !strings.Contains(got.Detail, "not understood") {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestNotListed(t *testing.T) {
	cases := []struct {
		name    string
		version string
		goos    string
		setup   func(s machine.System)
		env     map[string]string
		want    string
	}{
		{"GnuPG 2.3", "gpg (GnuPG) 2.3.8\n", "linux", nil, nil, "GnuPG 2.3.8 was not observed"},
		{"GnuPG 2.6", "gpg (GnuPG) 2.6.0\n", "linux", nil, nil, "GnuPG 2.6.0 was not observed"},
		{"version not read", "something else\n", "linux", nil, nil, "the version of /usr/bin/gpg was not read"},
		{"renamed build", "gpg (GnuPG/MacGPG2) 2.2.41\n", "linux", nil, nil, "the version of /usr/bin/gpg was not read"},
		{"version suffix", "gpg (GnuPG) 2.4.7-beta3\n", "linux", nil, nil, "the version of /usr/bin/gpg was not read"},
		{"Windows", "gpg (GnuPG) 2.4.7\n", "windows", nil, nil, `does not list GnuPG keys on Windows`},
		{"keyboxd", v25, "linux", func(s machine.System) {
			os.WriteFile(s.Path("/home/u/.gnupg/common.conf"), []byte("# x\n  use-keyboxd\n"), 0o600)
		}, nil, "kept by keyboxd"},
		{"common.conf unreadable", v25, "linux", func(s machine.System) {
			os.Mkdir(s.Path("/home/u/.gnupg/common.conf"), 0o700)
		}, nil, "/home/u/.gnupg/common.conf could not be read"},
		{"keyboxd database", v25, "linux", func(s machine.System) {
			os.WriteFile(s.Path("/home/u/.gnupg/common.conf"), []byte("# no use-keyboxd\n"), 0o600)
			os.MkdirAll(s.Path("/home/u/.gnupg/public-keys.d"), 0o700)
			os.WriteFile(s.Path("/home/u/.gnupg/public-keys.d/pubring.db"), nil, 0o600)
		}, nil, "keyboxd database /home/u/.gnupg/public-keys.d/pubring.db"},
		{"no pubring.kbx", v25, "linux", func(s machine.System) { os.Remove(s.Path("/home/u/.gnupg/pubring.kbx")) }, nil, "no regular file /home/u/.gnupg/pubring.kbx"},
		{"pubring.kbx is a directory", v25, "linux", func(s machine.System) {
			os.Remove(s.Path("/home/u/.gnupg/pubring.kbx"))
			os.Mkdir(s.Path("/home/u/.gnupg/pubring.kbx"), 0o700)
		}, nil, "no regular file"},
		{"no home", v25, "linux", func(s machine.System) { os.RemoveAll(s.Path("/home/u/.gnupg")) }, nil, "no GnuPG home at /home/u/.gnupg"},
		{"relative GNUPGHOME", v25, "linux", nil, map[string]string{"GNUPGHOME": "g"}, "GNUPGHOME is not an absolute path"},
		{"GNUPGHOME elsewhere", v25, "linux", nil, map[string]string{"GNUPGHOME": "/g"}, "no GnuPG home at /g"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &fake{version: c.version, listing: pub("-", "18", "e", "") + "\n" + grp(grip('A')) + "\n"}
			s := sys(t, c.goos, f, grip('A'))
			if c.setup != nil {
				c.setup(s)
			}
			if c.env != nil {
				path := s.Getenv("PATH")
				s.Getenv = func(k string) string {
					if k == "PATH" {
						return path
					}
					return c.env[k]
				}
			}
			got := one(t, s)
			if got.Status != finding.Unknown || !strings.Contains(got.Detail, c.want) {
				t.Fatalf("%+v", got)
			}
			if len(f.calls) != 1 {
				t.Fatalf("ran %q; only --version expected", f.calls)
			}
		})
	}
}

func TestNoGPG(t *testing.T) {
	f := &fake{}
	s := sys(t, "linux", f)
	os.Remove(s.Path("/usr/bin/gpg"))
	// PATH also has a relative entry: no observation that gpg is absent.
	if got := one(t, s); got.Status != finding.Unknown || got.Absent || !strings.Contains(got.Detail, "no gpg executable on PATH") || len(f.calls) != 0 {
		t.Fatalf("%+v %q", got, f.calls)
	}
	s.Getenv = envOf(map[string]string{"PATH": "/usr/bin"})
	// The GnuPG home is still there: not absent.
	if got := one(t, s); got.Status != finding.Unknown || got.Absent || len(f.calls) != 0 {
		t.Fatalf("absolute PATH without gpg, home present: %+v %q", got, f.calls)
	}
	os.RemoveAll(s.Path("/home/u/.gnupg"))
	if got := one(t, s); got.Status != finding.Unknown || !got.Absent || len(f.calls) != 0 {
		t.Fatalf("no gpg, no home: %+v %q", got, f.calls)
	}
}

func envOf(e map[string]string) func(string) string {
	return func(k string) string { return e[k] }
}

// notExist is what a registry read returns for a missing key or value.
func notExist(string, string) (string, error) { return "", fs.ErrNotExist }

// absentSys is a system with no gpg and no GnuPG home: absent unless a
// case puts something back.
func absentSys(t *testing.T, goos string) machine.System {
	t.Helper()
	s := sys(t, goos, &fake{})
	os.RemoveAll(s.Path("/usr"))
	os.RemoveAll(s.Path("/home/u/.gnupg"))
	os.MkdirAll(s.Path("/usr/bin"), 0o755)
	e := map[string]string{"PATH": "/usr/bin"}
	if goos == "windows" {
		e["APPDATA"] = "/home/u/AppData/Roaming"
		s.RegRead = notExist
	}
	s.Getenv = envOf(e)
	return s
}

// Each place absent needs: a hit or an error that is not "does not
// exist" keeps the finding counted.
func TestAbsentPlaces(t *testing.T) {
	mk := func(t *testing.T, p string) {
		t.Helper()
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, goos string
		edit       func(t *testing.T, s *machine.System)
		want       bool
	}{
		{"linux clean", "linux", func(*testing.T, *machine.System) {}, true},
		{"windows clean", "windows", func(*testing.T, *machine.System) {}, true},
		{"gpg2 on PATH", "linux", func(t *testing.T, s *machine.System) {
			os.WriteFile(s.Path("/usr/bin/gpg2"), []byte("x"), 0o755)
		}, false},
		{"gpg2.exe on PATH", "windows", func(t *testing.T, s *machine.System) {
			os.WriteFile(s.Path("/usr/bin/gpg2.exe"), []byte("x"), 0o755)
		}, false},
		{"default home present", "linux", func(t *testing.T, s *machine.System) { mk(t, s.Path("/home/u/.gnupg")) }, false},
		{"home unknown", "linux", func(t *testing.T, s *machine.System) { s.Home = "" }, false},
		{"home relative", "linux", func(t *testing.T, s *machine.System) { s.Home = "home/u" }, false},
		{"GNUPGHOME present", "linux", func(t *testing.T, s *machine.System) {
			mk(t, s.Path("/g"))
			s.Getenv = envOf(map[string]string{"PATH": "/usr/bin", "GNUPGHOME": "/g"})
		}, false},
		{"GNUPGHOME missing", "linux", func(t *testing.T, s *machine.System) {
			s.Getenv = envOf(map[string]string{"PATH": "/usr/bin", "GNUPGHOME": "/g"})
		}, true},
		{"GNUPGHOME missing, default home present", "linux", func(t *testing.T, s *machine.System) {
			// gpg uses GNUPGHOME; ~/.gnupg is not its home then.
			mk(t, s.Path("/home/u/.gnupg"))
			s.Getenv = envOf(map[string]string{"PATH": "/usr/bin", "GNUPGHOME": "/g"})
		}, true},
		{"GNUPGHOME relative", "linux", func(t *testing.T, s *machine.System) {
			s.Getenv = envOf(map[string]string{"PATH": "/usr/bin", "GNUPGHOME": "g"})
		}, false},
		{"APPDATA gnupg present", "windows", func(t *testing.T, s *machine.System) {
			mk(t, s.Path("/home/u/AppData/Roaming/gnupg"))
		}, false},
		{"APPDATA unset", "windows", func(t *testing.T, s *machine.System) {
			s.Getenv = envOf(map[string]string{"PATH": "/usr/bin"})
		}, false},
		{"APPDATA network", "windows", func(t *testing.T, s *machine.System) {
			s.Getenv = envOf(map[string]string{"PATH": "/usr/bin", "APPDATA": `\\server\share`})
		}, false},
		{"GNUPGHOME network", "windows", func(t *testing.T, s *machine.System) {
			s.Getenv = envOf(map[string]string{"PATH": "/usr/bin", "APPDATA": "/home/u/AppData/Roaming", "GNUPGHOME": `\\server\share`})
		}, false},
		{"no registry reader", "windows", func(t *testing.T, s *machine.System) { s.RegRead = nil }, false},
		{"registry HomeDir set", "windows", func(t *testing.T, s *machine.System) {
			s.RegRead = func(k, v string) (string, error) {
				if k == regHomeDirs[2] && v == "HomeDir" {
					return `D:\gpg`, nil
				}
				return "", fs.ErrNotExist
			}
		}, false},
		{"registry denied", "windows", func(t *testing.T, s *machine.System) {
			s.RegRead = func(k, v string) (string, error) {
				if k == regHomeDirs[1] {
					return "", fs.ErrPermission
				}
				return "", fs.ErrNotExist
			}
		}, false},
		{"GNUPGHOME set, registry not read", "windows", func(t *testing.T, s *machine.System) {
			// With GNUPGHOME set gpg does not read the registry.
			s.RegRead = nil
			s.Getenv = envOf(map[string]string{"PATH": "/usr/bin", "GNUPGHOME": "/g"})
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := absentSys(t, tc.goos)
			tc.edit(t, &s)
			if got := one(t, s); got.Status != finding.Unknown || got.Absent != tc.want {
				t.Fatalf("absent %v, want %v: %+v", got.Absent, tc.want, got)
			}
		})
	}
}

// A home that cannot be stat'ed for another reason than "does not exist"
// is no observation that it is missing.
func TestAbsentHomeUnreadable(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX permissions and a non-root user")
	}
	s := absentSys(t, "linux")
	parent := s.Path("/home/u")
	if err := os.Chmod(parent, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(parent, 0o700) })
	if got := one(t, s); got.Absent {
		t.Fatalf("home not stat'able, still absent: %+v", got)
	}
}

func TestListFails(t *testing.T) {
	f := &fake{version: v25, listErr: errors.New("exit status 2")}
	if got := one(t, sys(t, "linux", f)); got.Status != finding.Unknown || !strings.Contains(got.Detail, "could not list") {
		t.Fatalf("%+v", got)
	}
}

func TestRunAllowList(t *testing.T) {
	f := &fake{version: v25}
	s := sys(t, "linux", f)
	home := s.Path("/home/u/.gnupg")
	allowed := [][]string{
		append([]string{"/usr/bin/gpg"}, "--version"),
		append([]string{"/usr/bin/gpg"}, listArgs(home)...),
		append([]string{`C:\Program Files\GnuPG\bin\gpg.exe`}, "--version"),
	}
	for _, c := range allowed {
		if _, err := run(context.Background(), s, c[0], c[1:]...); err != nil {
			t.Errorf("%q refused: %v", c, err)
		}
	}
	list := listArgs(home)
	refused := [][]string{
		{"/usr/bin/gpg"},
		{"/usr/bin/gpg", "--version", "--list-keys"},
		{"/usr/bin/gpg", "--list-secret-keys"},
		{"/usr/bin/gpg", "--homedir", home, "--list-keys"},
		{"/usr/bin/gpg", "--homedir", "rel", "--no-options"},
		append([]string{"/usr/bin/gpg2"}, list...),
		append([]string{"/usr/bin/gpgconf"}, "--version"),
		append([]string{"/usr/bin/gpg-agent"}, "--version"),
		append(append([]string{"/usr/bin/gpg"}, list[:len(list)-1]...), "--list-secret-keys"),
		append(append([]string{"/usr/bin/gpg"}, list...), "--with-secret"),
		append([]string{"/usr/bin/gpg"}, listArgs(home + "x")[:4]...),
	}
	// The keyring must be pubring.kbx in the same home.
	odd := append([]string{"/usr/bin/gpg"}, list...)
	odd[13] = "/tmp/other.kbx"
	refused = append(refused, odd)
	n := len(f.calls)
	for _, c := range refused {
		if _, err := run(context.Background(), s, c[0], c[1:]...); !errors.Is(err, errRefused) {
			t.Errorf("%q not refused", c)
		}
	}
	if len(f.calls) != n {
		t.Fatalf("ran %q", f.calls[n:])
	}
}

func TestHomeNotAbsolute(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		for _, home := range []string{"", "home/u", "."} {
			f := &fake{version: v25, listing: pub("-", "8", "e", "ky768_cv25519") + "\n" + grp(grip('A'), grip('B')) + "\n"}
			s := sys(t, goos, f, grip('A'), grip('B'))
			s.Home = home
			got := one(t, s)
			want := "home directory"
			if goos == "windows" {
				want = "does not list GnuPG keys on Windows"
			}
			if got.Status != finding.Unknown || !strings.Contains(got.Detail, want) || len(f.calls) != 1 {
				t.Errorf("%s %q: %+v %q", goos, home, got, f.calls)
			}
		}
	}
	// An absolute GNUPGHOME does not need the home directory.
	f := &fake{version: v25, listing: pub("-", "8", "e", "ky768_cv25519") + "\n" + grp(grip('A'), grip('B')) + "\n"}
	s := sys(t, "linux", f, grip('A'), grip('B'))
	s.Home = ""
	s.Getenv = func(k string) string {
		return map[string]string{"PATH": "/usr/bin", "GNUPGHOME": "/home/u/.gnupg"}[k]
	}
	if got := one(t, s); got.Status != finding.Protected {
		t.Fatalf("%+v", got)
	}
}

// own follows a symlink in private-keys-v1.d: a classical key whose file
// is a link is still the user's own and keeps the finding unprotected.
func TestOwnFollowsLinks(t *testing.T) {
	A, B, C, D := grip('A'), grip('B'), grip('C'), grip('D')
	listing := strings.Join([]string{pub("-", "22", "scESC", "ed25519"), grp(A), sub("-", "18", "e", "cv25519"), grp(B), sub("-", "8", "e", "ky768_cv25519"), grp(C, D)}, "\n") + "\n"
	key := func(s machine.System, g string) string { return s.Path("/home/u/.gnupg/private-keys-v1.d", g+".key") }
	cases := []struct {
		name  string
		link  bool
		setup func(s machine.System)
		want  finding.Status
		text  string
	}{
		{"directory named like a key", false, func(s machine.System) { os.Mkdir(key(s, B), 0o700) }, finding.Unknown, "not a regular file"},
		{"link to a key file", true, func(s machine.System) {
			real := s.Path("/elsewhere/B.key")
			os.MkdirAll(filepath.Dir(real), 0o700)
			os.WriteFile(real, []byte("x"), 0o600)
			if err := os.Symlink(real, key(s, B)); err != nil {
				t.Fatal(err)
			}
		}, finding.Unprotected, "1 ECDH (cv25519)"},
		{"link to a directory", true, func(s machine.System) {
			if err := os.Symlink(s.Path("/home/u"), key(s, B)); err != nil {
				t.Fatal(err)
			}
		}, finding.Unknown, "not a regular file"},
		{"dangling link", true, func(s machine.System) {
			if err := os.Symlink(s.Path("/nowhere"), key(s, B)); err != nil {
				t.Fatal(err)
			}
		}, finding.Unprotected, "2 own usable encryption keys: 1 ECDH (cv25519), 1 Kyber"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.link && runtime.GOOS == "windows" {
				t.Skip("symlinks need a privilege Windows runners do not grant by default")
			}
			f := &fake{version: v25, listing: listing}
			s := sys(t, "linux", f, A, C, D)
			c.setup(s)
			got := one(t, s)
			if got.Status != c.want || !strings.Contains(got.Evidence+got.Detail, c.text) {
				t.Fatalf("%+v", got)
			}
		})
	}
}

// A certificate (a pub and its subs) is the user's own when any keygrip of
// any of its keys has a file; then every usable encryption key in it is
// judged, whether or not its own secret key file is here.
func TestOwnCertificate(t *testing.T) {
	A, B, C, D, E := grip('A'), grip('B'), grip('C'), grip('D'), grip('E')
	ed := func(g string) []string { return []string{pub("-", "22", "scESC", "ed25519"), grp(g)} }
	ky := func(g ...string) []string { return []string{sub("-", "8", "e", "ky768_cv25519"), grp(g...)} }
	cv := func(validity, g string) []string { return []string{sub(validity, "18", "e", "cv25519"), grp(g)} }
	cat := func(parts ...[]string) []string {
		var all []string
		for _, p := range parts {
			all = append(all, p...)
		}
		return all
	}
	key := func(s machine.System, g string) string { return s.Path("/home/u/.gnupg/private-keys-v1.d", g+".key") }
	cases := []struct {
		name    string
		listing []string
		own     []string
		link    bool
		setup   func(s machine.System)
		want    finding.Status
		texts   []string
	}{
		{"a: classical subkey without its file", cat(ed(A), cv("-", B), ky(C, D)), []string{A, C, D}, false, nil,
			finding.Unprotected, []string{"2 own usable encryption keys: 1 ECDH (cv25519), 1 Kyber", "1 of the 2 own usable encryption keys without a secret key file here"}},
		{"b: dangling link", cat(ed(A), cv("-", B), ky(C, D)), []string{A, C, D}, true, func(s machine.System) {
			if err := os.Symlink(s.Path("/nowhere"), key(s, B)); err != nil {
				t.Fatal(err)
			}
		}, finding.Unprotected, []string{"1 ECDH (cv25519)", "1 of the 2 own usable"}},
		{"c: someone else's certificate", cat(ed(A), cv("-", B), ed(C), ky(D, E)), []string{C, D, E}, false, nil,
			finding.Protected, []string{"1 own usable encryption keys: 1 Kyber", "0 of the 1 own usable", "not counted: 1 encryption keys in certificates with no secret key file here"}},
		{"d: offline primary, classical subkey", cat(ed(A), cv("-", B), ky(C, D)), []string{B, C, D}, false, nil,
			finding.Unprotected, []string{"1 ECDH (cv25519)", "0 of the 2 own usable"}},
		{"d: offline primary, hybrid subkey", cat(ed(A), ky(C, D)), []string{C, D}, false, nil,
			finding.Protected, []string{"1 own usable encryption keys: 1 Kyber", "0 of the 1 own usable"}},
		{"e: only the signing primary has a file", []string{pub("-", "1", "scSC", ""), grp(A), sub("-", "1", "e", ""), grp(B)}, []string{A}, false, nil,
			finding.Unprotected, []string{"1 own usable encryption keys: 1 RSA", "1 of the 1 own usable"}},
		{"f: only a revoked subkey has a file", cat(ed(A), cv("r", B), cv("-", C)), []string{B}, false, nil,
			finding.Unprotected, []string{"1 own usable encryption keys: 1 ECDH (cv25519)", "1 of the 1 own usable", "1 revoked, expired or disabled"}},
		{"g: one of two Kyber keygrips", cat(ed(A), ky(B, C)), []string{B}, false, nil,
			finding.Protected, []string{"1 own usable encryption keys: 1 Kyber", "1 of the 1 own usable encryption keys without a secret key file here"}},
		{"h: subkey before any primary", cat(cv("-", B), ed(A), ky(C, D)), []string{A, B, C, D}, false, nil,
			finding.Unknown, []string{"not understood: a subkey comes before any primary key"}},
		{"i: non-encrypting key's name is a directory", cat(ed(A), ky(B, C)), []string{B, C}, false, func(s machine.System) {
			if err := os.Mkdir(key(s, A), 0o700); err != nil {
				t.Fatal(err)
			}
		}, finding.Unknown, []string{"a name in private-keys-v1.d is not a regular file"}},
		{"i: error after a missing file in the same certificate", cat(ed(A), cv("-", B), ky(C, D)), []string{C}, false, func(s machine.System) {
			if err := os.Mkdir(key(s, D), 0o700); err != nil {
				t.Fatal(err)
			}
		}, finding.Unknown, []string{"not a regular file"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.link && runtime.GOOS == "windows" {
				t.Skip("symlinks need a privilege Windows runners do not grant by default")
			}
			f := &fake{version: v25, listing: strings.Join(c.listing, "\n") + "\n"}
			s := sys(t, "linux", f, c.own...)
			if c.setup != nil {
				c.setup(s)
			}
			got := one(t, s)
			if got.Status != c.want {
				t.Fatalf("%s: %+v", got.Status, got)
			}
			for _, want := range c.texts {
				if !strings.Contains(got.Evidence+"; "+got.Detail, want) {
					t.Errorf("no %q in %+v", want, got)
				}
			}
		})
	}
}

// A link in private-keys-v1.d with no target makes its certificate the
// user's own but never supports protected: classical keys still give
// unprotected, and otherwise the finding is unknown.
func TestDanglingLink(t *testing.T) {
	A, B, C, D, E, F := grip('A'), grip('B'), grip('C'), grip('D'), grip('E'), grip('F')
	ed := func(validity, g string) []string { return []string{pub(validity, "22", "scESC", "ed25519"), grp(g)} }
	ky := func(g ...string) []string { return []string{sub("-", "8", "e", "ky768_cv25519"), grp(g...)} }
	cv := func(g string) []string { return []string{sub("-", "18", "e", "cv25519"), grp(g)} }
	cat := func(parts ...[]string) []string {
		var all []string
		for _, p := range parts {
			all = append(all, p...)
		}
		return all
	}
	key := func(s machine.System, g string) string { return s.Path("/home/u/.gnupg/private-keys-v1.d", g+".key") }
	cases := []struct {
		name     string
		listing  []string
		own      []string
		dangling []string
		dir      string
		want     finding.Status
		texts    []string
	}{
		{"1: classical certificate of dangling links next to a hybrid one", cat(ed("-", A), cv(B), ed("-", C), ky(D, E)), []string{C, D, E}, []string{A, B}, "",
			finding.Unprotected, []string{"2 own usable encryption keys: 1 ECDH (cv25519), 1 Kyber", "1 of the 2 own usable encryption keys without a secret key file here", "not counted: 0 encryption keys", "a link with no target"}},
		{"2: hybrid certificate of dangling links only", cat(ed("-", A), ky(B, C)), nil, []string{A, B, C}, "",
			finding.Unknown, []string{"1 own usable encryption keys: 1 Kyber", "1 of the 1 own usable", "a link with no target"}},
		{"3: hybrid certificate with files and one dangling link in another", cat(ed("-", A), ky(B, C), ed("-", D), ky(E, F)), []string{A, B, C}, []string{D}, "",
			finding.Unknown, []string{"2 own usable encryption keys: 2 Kyber", "1 of the 2 own usable", "a link with no target"}},
		{"4: dangling classical subkey link in an own certificate", cat(ed("-", A), cv(B), ky(C, D)), []string{A, C, D}, []string{B}, "",
			finding.Unprotected, []string{"1 ECDH (cv25519)", "1 of the 2 own usable", "a link with no target"}},
		{"5: a revoked primary does not carry over to the next certificate", cat(ed("r", A), cv(B), ed("-", C), cv(D)), []string{C, D}, nil, "",
			finding.Unprotected, []string{"1 own usable encryption keys: 1 ECDH (cv25519)", "1 revoked, expired or disabled"}},
		{"6: a directory in a later, not own certificate outweighs a classical one", cat(ed("-", A), cv(B), ed("-", C), ky(D, E)), []string{A, B}, nil, E,
			finding.Unknown, []string{"not a regular file"}},
		{"7: only the primary has a file, hybrid subkey without one", cat(ed("-", A), ky(B, C)), []string{A}, nil, "",
			finding.Protected, []string{"1 own usable encryption keys: 1 Kyber", "1 of the 1 own usable encryption keys without a secret key file here"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if len(c.dangling) > 0 && runtime.GOOS == "windows" {
				t.Skip("symlinks need a privilege Windows runners do not grant by default")
			}
			f := &fake{version: v25, listing: strings.Join(c.listing, "\n") + "\n"}
			s := sys(t, "linux", f, c.own...)
			os.MkdirAll(s.Path("/home/u/.gnupg/private-keys-v1.d"), 0o700)
			for _, g := range c.dangling {
				if err := os.Symlink(s.Path("/nowhere", g), key(s, g)); err != nil {
					t.Fatal(err)
				}
			}
			if c.dir != "" {
				if err := os.Mkdir(key(s, c.dir), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			got := one(t, s)
			if got.Status != c.want {
				t.Fatalf("%s: %+v", got.Status, got)
			}
			for _, want := range c.texts {
				if !strings.Contains(got.Evidence+"; "+got.Detail, want) {
					t.Errorf("no %q in %+v", want, got)
				}
			}
		})
	}
}
