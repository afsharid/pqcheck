package opensslcheck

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

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type exitErr int

func (e exitErr) Error() string { return "exit status" }
func (e exitErr) ExitCode() int { return int(e) }

// reply is what the fake openssl prints for one argument list.
type reply struct {
	out string
	err error
}

type fake struct {
	replies map[string]reply // by strings.Join(args, " ")
	calls   [][]string
}

func (f *fake) run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	r, ok := f.replies[strings.Join(args, " ")]
	if !ok {
		return nil, errors.New("no reply")
	}
	return []byte(r.out), r.err
}

var goosList = []string{"darwin", "linux", "windows"}

// sys returns a fake system with openssl at <root>/<dir>/openssl[.exe]
// for each dir, and PATH set to path.
func sys(t *testing.T, goos, path string, f *fake, dirs ...string) machine.System {
	t.Helper()
	root := t.TempDir()
	name := "openssl"
	sep := ":"
	if goos == "windows" {
		name, sep = "openssl.exe", ";"
	}
	for _, d := range dirs {
		p := filepath.Join(root, d, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return machine.System{
		GOOS: goos, Root: root, Home: "/h",
		Getenv: func(k string) string {
			if k == "PATH" {
				return strings.ReplaceAll(path, ":", sep)
			}
			return ""
		},
		Run: f.run,
	}
}

func audit1(t *testing.T, s machine.System) finding.Finding {
	t.Helper()
	fs := Audit(context.Background(), s)
	if len(fs) != 1 {
		t.Fatalf("%d findings: %+v", len(fs), fs)
	}
	f := fs[0]
	if f.ID != ID || f.Title != Title || !strings.Contains(f.Title, "availability") {
		t.Fatalf("id/title %q %q", f.ID, f.Title)
	}
	if f.Status == finding.Capable && f.Evidence == "" {
		t.Fatal("capable without evidence")
	}
	if f.Status != finding.Capable && !strings.HasSuffix(f.Fix, guide.URL("openssl")) {
		t.Fatalf("fix %q has no guide link", f.Fix)
	}
	if !strings.Contains(f.Detail, "pqcheck verify tls") || !strings.Contains(f.Detail, "another TLS library") {
		t.Fatalf("detail %q lacks the limits", f.Detail)
	}
	return f
}

func TestVerdicts(t *testing.T) {
	ver := reply{out: "OpenSSL 3.5.9 29 Sep 2026 (Library: OpenSSL 3.5.9 29 Sep 2026)\n"}
	cases := []struct {
		name    string
		replies map[string]reply
		want    finding.Status
		check   func(t *testing.T, f finding.Finding)
	}{
		{"3.5 lists ML-KEM", map[string]reply{
			"version": ver, "list -kem-algorithms": {out: fixture(t, "kem-3.5.9.txt")},
			"list -signature-algorithms": {out: fixture(t, "sig-3.5.9.txt")},
		}, finding.Capable, func(t *testing.T, f finding.Finding) {
			for _, h := range []string{"X25519MLKEM768 @ default", "X448MLKEM1024 @ default", "SecP256r1MLKEM768 @ default", "SecP384r1MLKEM1024 @ default"} {
				if !strings.Contains(f.Evidence, h) {
					t.Errorf("evidence %q lacks %q", f.Evidence, h)
				}
			}
			if strings.Contains(f.Evidence, "ML-KEM-768") {
				t.Errorf("evidence %q holds a pure ML-KEM line", f.Evidence)
			}
			if !strings.HasPrefix(f.Version, "OpenSSL 3.5.9") || !strings.Contains(f.Detail, "ML-DSA-65") {
				t.Errorf("version %q detail %q", f.Version, f.Detail)
			}
		}},
		{"3.0 lists no ML-KEM", map[string]reply{
			"version":              {out: "OpenSSL 3.0.22 25 Aug 2026 (Library: OpenSSL 3.0.22 25 Aug 2026)\n"},
			"list -kem-algorithms": {out: fixture(t, "kem-3.0.22.txt")}, "list -signature-algorithms": {out: fixture(t, "sig-3.0.22.txt")},
		}, finding.Unprotected, func(t *testing.T, f finding.Finding) {
			if !strings.Contains(f.Evidence, "RSA, rsaEncryption") || !strings.Contains(f.Detail, "ML-DSA signatures: not listed") {
				t.Errorf("evidence %q detail %q", f.Evidence, f.Detail)
			}
		}},
		// LibreSSL 3.3.6 (macOS /usr/bin/openssl): `list` is an invalid
		// command; it exits 0 with an empty standard output.
		{"LibreSSL", map[string]reply{
			"version": {out: "LibreSSL 3.3.6\n"}, "list -kem-algorithms": {}, "list -signature-algorithms": {},
		}, finding.Unknown, func(t *testing.T, f finding.Finding) {
			if f.Version != "LibreSSL 3.3.6" || !strings.Contains(f.Detail, "could not read") {
				t.Errorf("version %q detail %q", f.Version, f.Detail)
			}
		}},
		{"command error", map[string]reply{
			"version": ver, "list -kem-algorithms": {out: fixture(t, "kem-3.5.9.txt"), err: exitErr(1)},
		}, finding.Unknown, func(t *testing.T, f finding.Finding) {
			if !strings.Contains(f.Detail, "failed") || f.Evidence != "" {
				t.Errorf("detail %q evidence %q", f.Detail, f.Evidence)
			}
		}},
		{"unparsed output", map[string]reply{
			"version": ver, "list -kem-algorithms": {out: fixture(t, "kem-3.5.9.txt") + "Error: something ML-KEM-768\n"},
		}, finding.Unknown, nil},
		{"version fails, list decides", map[string]reply{
			"version": {err: exitErr(1)}, "list -kem-algorithms": {out: "  X25519MLKEM768 @ default\r\n"},
			"list -signature-algorithms": {err: exitErr(1)},
		}, finding.Capable, func(t *testing.T, f finding.Finding) {
			if f.Version != "" || !strings.Contains(f.Detail, "not known") {
				t.Errorf("version %q detail %q", f.Version, f.Detail)
			}
		}},
		{"pure ML-KEM only", map[string]reply{
			"version": ver, "list -kem-algorithms": {out: strings.Join(strings.SplitAfter(fixture(t, "kem-3.5.9.txt"), "\n")[:7], "")},
			"list -signature-algorithms": {out: fixture(t, "sig-3.5.9.txt")},
		}, finding.Unknown, func(t *testing.T, f finding.Finding) {
			if f.Evidence != "" || !strings.Contains(f.Detail, "no hybrid listed") || !strings.Contains(f.Detail, "ML-KEM-768, MLKEM768") {
				t.Errorf("evidence %q detail %q", f.Evidence, f.Detail)
			}
		}},
		{"one hybrid among pure names", map[string]reply{
			"version": ver, "list -kem-algorithms": {out: "  { 2.16.840.1.101.3.4.4.2, ML-KEM-768 } @ default\n  secp256r1mlkem768 @ x\n"},
			"list -signature-algorithms": {},
		}, finding.Capable, func(t *testing.T, f finding.Finding) {
			if f.Evidence != "openssl list -kem-algorithms: secp256r1mlkem768 @ x" {
				t.Errorf("evidence %q", f.Evidence)
			}
		}},
		{"a name that only contains ML-KEM", map[string]reply{
			"version": ver, "list -kem-algorithms": {out: "  NOT-ML-KEM-768 @ default\n  { 1.2.3, ML-KEM-768-draft } @ x\n"},
			"list -signature-algorithms": {out: "  ML-DSA-44x @ default\n"},
		}, finding.Unprotected, nil},
	}
	for _, goos := range goosList {
		for _, c := range cases {
			t.Run(goos+"/"+c.name, func(t *testing.T) {
				f := &fake{replies: c.replies}
				s := sys(t, goos, "/usr/local/bin", f, "/usr/local/bin")
				got := audit1(t, s)
				if got.Status != c.want {
					t.Fatalf("status %s, want %s: %+v", got.Status, c.want, got)
				}
				if got.Client != filepath.Join("/usr/local/bin", filepath.Base(got.Client)) {
					t.Errorf("client %q", got.Client)
				}
				if c.check != nil {
					c.check(t, got)
				}
			})
		}
	}
}

func TestToolMissing(t *testing.T) {
	for _, goos := range goosList {
		f := &fake{}
		// PATH names a directory without openssl, a relative one with it, and an empty entry.
		s := sys(t, goos, "/empty:rel/bin::/also", f, "rel/bin")
		os.MkdirAll(s.Path("/empty"), 0o755)
		got := audit1(t, s)
		if got.Status != finding.Unknown || got.Client != "" || !strings.Contains(got.Detail, "no openssl") {
			t.Errorf("%s: %+v", goos, got)
		}
		// The relative entry has one: not an observation that none exists.
		if got.Absent {
			t.Errorf("%s: absent with an openssl in a relative PATH entry", goos)
		}
		if len(f.calls) != 0 {
			t.Errorf("%s: ran %q", goos, f.calls)
		}
	}
}

// Absent needs every PATH entry absolute and none holding an openssl,
// executable or not.
func TestToolAbsent(t *testing.T) {
	for _, goos := range goosList {
		for _, c := range []struct {
			path string
			want bool
		}{
			{"/empty:/also", true},
			{"/empty:/plain", false},
			{"", false},
		} {
			f := &fake{}
			s := sys(t, goos, c.path, f)
			// /plain holds a file named openssl that is not executable.
			name := "openssl"
			if goos == "windows" {
				name += ".exe"
			}
			os.MkdirAll(s.Path("/plain"), 0o755)
			if err := os.WriteFile(s.Path("/plain", name), nil, 0o644); err != nil {
				t.Fatal(err)
			}
			got := Audit(context.Background(), s)
			if len(got) != 1 || got[0].Status != finding.Unknown || got[0].Absent != c.want {
				t.Errorf("%s PATH %q: %+v, want absent %v", goos, c.path, got, c.want)
			}
		}
	}
}

// Each distinct executable on PATH is reported in PATH order; a directory
// named twice is reported once.
func TestSeveralOnPath(t *testing.T) {
	for _, goos := range goosList {
		f := &fake{replies: map[string]reply{"version": {out: "X\n"}, "list -kem-algorithms": {}, "list -signature-algorithms": {}}}
		s := sys(t, goos, "/a:/b:/a", f, "/a", "/b")
		fs := Audit(context.Background(), s)
		if len(fs) != 2 || filepath.Dir(fs[0].Client) != filepath.FromSlash("/a") || filepath.Dir(fs[1].Client) != filepath.FromSlash("/b") {
			t.Errorf("%s: %+v", goos, fs)
		}
	}
}

func TestOnlyAllowedArguments(t *testing.T) {
	for _, goos := range goosList {
		f := &fake{replies: map[string]reply{
			"version": {out: "X\n"}, "list -kem-algorithms": {out: fixture(t, "kem-3.5.9.txt")},
			"list -signature-algorithms": {out: fixture(t, "sig-3.5.9.txt")},
		}}
		Audit(context.Background(), sys(t, goos, "/x", f, "/x"))
		if len(f.calls) != 3 {
			t.Errorf("%s: calls %q", goos, f.calls)
		}
	}
	s := machine.System{Run: func(context.Context, string, ...string) ([]byte, error) {
		t.Fatal("refused arguments reached Run")
		return nil, nil
	}}
	for _, bad := range [][]string{{"req", "-new"}, {"list"}, {"list", "-kem-algorithms", "-out", "x"}, {"genpkey"}, {}} {
		if _, err := run(context.Background(), s, "/x/openssl", bad...); !errors.Is(err, errRefused) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func realSystem() machine.System { return machine.Real() }
