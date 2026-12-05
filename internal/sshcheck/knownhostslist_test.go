package sshcheck

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/afsharid/pqcheck/internal/finding"
)

// W2 of round W. ssh -G prints UserKnownHostsFile and GlobalKnownHostsFile
// unquoted, the paths joined by one space, so "A B" is one path with a
// space or two paths. pqcheck reads a list only when one reading is
// proven:
//   - no line in any config file ssh reads sets the list, and pqcheck does
//     not pass it, so the value is ssh's built-in default, and it is
//     exactly "P P2" with P ending in known_hosts (ssh_known_hosts for the
//     global list): the files are P and P2;
//   - or every single-space part starts an absolute path and no join of
//     two or more adjacent parts exists on disk.
//
// Anything else is unknown before any connection.

// khList runs Verify through Resolve: a fake ssh prints key with value,
// and the config file ssh is given holds cfgText.
func khList(t *testing.T, s *testServer, key, value, cfgText string, skipPrescan bool) run {
	t.Helper()
	return resolveRun(t, s, key+" "+value+"\n", cfgText, skipPrescan)
}

// resolveRun runs Verify through Resolve: a fake ssh prints the server's
// hostname and port, kexalgorithms with the hybrid, then lines, and the
// config file ssh is given holds cfgText.
func resolveRun(t *testing.T, s *testServer, lines, cfgText string, skipPrescan bool) run {
	t.Helper()
	host, port, _ := net.SplitHostPort(s.addr)
	cfg := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(cfg, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeSSH(t, func(args ...string) (string, string, error) {
		if args[0] == "-V" {
			return "", "OpenSSH_test\n", nil
		}
		return "hostname " + host + "\nport " + port + "\nkexalgorithms " + hybrid + "\n" + lines, "", nil
	})
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	var r run
	v := Verifier{Log: &log, SSH: self, Timeout: 5 * time.Second,
		Options: Options{ConfigFile: cfg, skipPrescan: skipPrescan},
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			r.dials++
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}}
	r.f = v.Verify(context.Background(), "test-host")
	r.log = log.String()
	if r.f.Status == finding.Protected && r.f.Evidence == "" {
		t.Error("protected finding carries no evidence")
	}
	return r
}

// khKeys are the two lists, with the config keyword and the default
// file name of each.
var khKeys = []struct{ key, kw, name string }{
	{"userknownhostsfile", "UserKnownHostsFile", "known_hosts"},
	{"globalknownhostsfile", "GlobalKnownHostsFile", "ssh_known_hosts"},
}

func wantNoConnection(t *testing.T, what string, s *testServer, before int32, r run) {
	t.Helper()
	if r.f.Status != finding.Unknown || r.dials != 0 || s.accepted.Load() != before || strings.Contains(r.log, "connecting to") {
		t.Errorf("%s: status %s, dials %d, evidence %q, detail %q; want unknown and no connection",
			what, r.f.Status, r.dials, r.f.Evidence, r.f.Detail)
	}
}

func mkfile(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// (a) `UserKnownHostsFile <kh> "<d>/a /revoked"`: ssh -G prints
// "<kh> <d>/a /revoked" and ssh reads <kh> and "<d>/a /revoked", which
// revokes the server's key. pqcheck must not take "<d>/a" and "/revoked"
// for two missing files.
func TestVerifyKnownHostsSetJoinExistsIsUnknown(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip(`Windows cannot create the directory "a " (a name ending in a space)`)
	}
	s := startServer(t, hybrid)
	kh := knownHostsFile(t, s.line())
	d := t.TempDir()
	mkfile(t, filepath.Join(d, "a ", "revoked"), []byte("@revoked "+s.line()+"\n"))
	for _, k := range khKeys {
		before := s.accepted.Load()
		r := khList(t, s, k.key, kh+" "+d+"/a /revoked", k.kw+" "+kh+` "`+d+`/a /revoked"`+"\n", false)
		wantNoConnection(t, k.key, s, before, r)
		if !strings.Contains(r.f.Detail, "line 1") {
			t.Errorf("%s: detail %q does not name the config line", k.key, r.f.Detail)
		}
	}
}

// (b) The config sets the list to what looks like the default pair in a
// home with a space: `UserKnownHostsFile "<H>/.ssh/known_hosts"
// <H>/.ssh/known_hosts2`. ssh -G prints the default-looking pair, but ssh
// reads "<H>/.ssh/known_hosts", "<base>/Jane" and the relative
// "Doe/.ssh/known_hosts2", which here revokes the server's key.
func TestVerifyKnownHostsSetDefaultLookingPairIsUnknown(t *testing.T) {
	s := startServer(t, hybrid)
	cwd := t.TempDir()
	t.Chdir(cwd)
	for _, k := range khKeys {
		home := filepath.ToSlash(filepath.Join(t.TempDir(), "Jane Doe"))
		p := home + "/.ssh/" + k.name
		mkfile(t, filepath.FromSlash(p), []byte(s.line()+"\n"))
		mkfile(t, filepath.Join(cwd, "Doe", ".ssh", k.name+"2"), []byte("@revoked "+s.line()+"\n"))
		before := s.accepted.Load()
		r := khList(t, s, k.key, p+" "+p+"2", k.kw+` "`+p+`" `+p+"2\n", false)
		wantNoConnection(t, k.key, s, before, r)
	}
}

// (c) A path with a space set on its own, `UserKnownHostsFile "<d>/a
// b/known_hosts"`, is one reading of several even when the file exists and
// no shorter join does: pqcheck cannot tell it from "<d>/a" and
// "b/known_hosts". This is the cost of the rule.
func TestVerifyKnownHostsSetPathWithSpaceIsUnknown(t *testing.T) {
	s := startServer(t, hybrid)
	for _, k := range khKeys {
		p := filepath.ToSlash(filepath.Join(t.TempDir(), "a b", k.name))
		mkfile(t, filepath.FromSlash(p), []byte(s.line()+"\n"))
		before := s.accepted.Load()
		r := khList(t, s, k.key, p, k.kw+` "`+p+`"`+"\n", false)
		wantNoConnection(t, k.key, s, before, r)
	}
}

// Every form of a line that sets the list counts, wherever it is: the
// default-looking pair in a home with a space is then not proven.
func TestVerifyKnownHostsSetLineForms(t *testing.T) {
	s := startServer(t, hybrid)
	for _, k := range khKeys {
		home := filepath.ToSlash(filepath.Join(t.TempDir(), "Jane Doe"))
		p := home + "/.ssh/" + k.name
		mkfile(t, filepath.FromSlash(p), []byte(s.line()+"\n"))
		pair := p + " " + p + "2"
		inc := filepath.Join(t.TempDir(), "included")
		mkfile(t, inc, []byte(k.kw+" "+pair+"\n"))
		for _, cfg := range []string{
			`"` + k.kw + `" ` + pair + "\n",
			"=" + k.kw + " " + pair + "\n",
			strings.ToUpper(k.kw) + "=" + pair + "\n",
			"   " + k.kw + " " + pair + "\n",
			"\t" + k.kw + "\t" + pair + "\n",
			"Include " + filepath.ToSlash(inc) + "\n",
			"Host nomatch\n    " + k.kw + " " + pair + "\n",
			"Match host nomatch\n    " + k.kw + " " + pair + "\n",
		} {
			before := s.accepted.Load()
			r := khList(t, s, k.key, pair, cfg, false)
			wantNoConnection(t, k.key+" with config "+strings.ReplaceAll(cfg, "\n", `\n`), s, before, r)
		}
	}
}

// Without the scan there is no proof: the default-looking pair in a home
// with a space is unknown.
func TestVerifyKnownHostsSkipPrescanNoProof(t *testing.T) {
	s := startServer(t, hybrid)
	for _, k := range khKeys {
		p := filepath.ToSlash(filepath.Join(t.TempDir(), "Jane Doe", ".ssh", k.name))
		mkfile(t, filepath.FromSlash(p), []byte(s.line()+"\n"))
		before := s.accepted.Load()
		r := khList(t, s, k.key, p+" "+p+"2", "", true)
		wantNoConnection(t, k.key, s, before, r)
	}
}

// More than 64 parts is unknown.
func TestVerifyKnownHostsTooManyParts(t *testing.T) {
	s := startServer(t, hybrid)
	kh := knownHostsFile(t, s.line())
	d := filepath.ToSlash(t.TempDir())
	parts := []string{kh}
	for i := 0; i < 64; i++ {
		parts = append(parts, d+"/missing")
	}
	for _, k := range khKeys {
		before := s.accepted.Load()
		r := khList(t, s, k.key, strings.Join(parts, " "), k.kw+" x\n", false)
		wantNoConnection(t, k.key, s, before, r)
	}
}

// A join pqcheck cannot Lstat (here a directory it may not search) may
// exist: unknown, where before the part was skipped as unreadable.
func TestVerifyKnownHostsJoinLstatErrorIsUnknown(t *testing.T) {
	noRead(t)
	s := startServer(t, hybrid)
	kh := knownHostsFile(t, s.line())
	d := t.TempDir()
	locked := filepath.Join(d, "locked")
	if err := os.Mkdir(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	lock(t, locked)
	for _, k := range khKeys {
		before := s.accepted.Load()
		r := khList(t, s, k.key, kh+" "+locked+"/x /y", k.kw+" x\n", false)
		wantNoConnection(t, k.key, s, before, r)
	}
}

// Guards. With no line setting the list, the default pair in a home with
// a space is read as two files: verify proceeds, and a revocation in P2
// makes ssh refuse the key, so pqcheck does not say protected. A comment
// naming the keyword sets nothing.
func TestVerifyKnownHostsProvenDefaultPair(t *testing.T) {
	s := startServer(t, hybrid)
	for _, k := range khKeys {
		for _, cfg := range []string{"", "# " + k.kw + " /x\n", "  #" + k.kw + " /x\n"} {
			home := filepath.ToSlash(filepath.Join(t.TempDir(), "Jane Doe"))
			p := home + "/.ssh/" + k.name
			mkfile(t, filepath.FromSlash(p), []byte(s.line()+"\n"))
			r := khList(t, s, k.key, p+" "+p+"2", cfg, false)
			if r.f.Status != finding.Protected || r.dials != 1 || !strings.Contains(r.f.Evidence, "host key matches known_hosts") {
				t.Errorf("%s, config %q, P2 missing: status %s, dials %d, evidence %q, detail %q; want protected with a known_hosts match",
					k.key, cfg, r.f.Status, r.dials, r.f.Evidence, r.f.Detail)
			}
			mkfile(t, filepath.FromSlash(p+"2"), []byte("@revoked "+s.line()+"\n"))
			r = khList(t, s, k.key, p+" "+p+"2", cfg, false)
			if r.f.Status == finding.Protected || r.dials != 1 {
				t.Errorf("%s, config %q, P2 revokes: status %s, dials %d, detail %q; want a connection and no protected",
					k.key, cfg, r.f.Status, r.dials, r.f.Detail)
			}
		}
		// The default pair without a space.
		p := filepath.ToSlash(filepath.Join(t.TempDir(), "jane", ".ssh", k.name))
		mkfile(t, filepath.FromSlash(p), []byte(s.line()+"\n"))
		if r := khList(t, s, k.key, p+" "+p+"2", "", false); r.f.Status != finding.Protected || r.dials != 1 {
			t.Errorf("%s, default pair without a space: status %s, dials %d, detail %q; want protected",
				k.key, r.f.Status, r.dials, r.f.Detail)
		}
	}
}

// A known_hosts value pqcheck cannot resolve to files is unknown before
// connecting, and the evidence holds what pqcheck saw — the reason, not
// an empty string.
func TestVerifyKnownHostsListFailEvidenceIsUnknown(t *testing.T) {
	s := startServer(t, hybrid)
	_, port, _ := net.SplitHostPort(s.addr)
	for _, tc := range []struct {
		name string
		list []string
		want string
	}{
		{"a % in the list", []string{"/x%y"}, "holds a %"},
		{"none beside a path", []string{"/x", "none"}, "beside a path"},
		{"a part that starts no path", []string{"/x", "rel"}, "does not start an absolute path"},
	} {
		c := Client{Hostname: "localhost", Port: port, Kex: []string{hybrid}, UserKnownHosts: tc.list}
		before := s.accepted.Load()
		r := caseRun(t, s, c)
		wantNoConnection(t, tc.name, s, before, r)
		if !strings.Contains(r.f.Evidence, tc.want) {
			t.Errorf("%s: evidence %q does not hold what pqcheck saw (%q)", tc.name, r.f.Evidence, tc.want)
		}
	}
}

// An explicit list "/a /b" whose join does not exist is read as two
// files: a revocation in the second is seen.
func TestVerifyKnownHostsExplicitTwoPathsBothRead(t *testing.T) {
	s := startServer(t, hybrid)
	kh := knownHostsFile(t, s.line())
	rev := knownHostsFile(t, "@revoked "+s.line())
	for _, k := range khKeys {
		r := khList(t, s, k.key, kh+" "+rev, k.kw+" "+kh+" "+rev+"\n", false)
		// On Windows the join of two drive paths holds a ":" inside a
		// name; Lstat fails with an error other than not-found there, and
		// pqcheck then takes the list as unknown before connecting.
		if runtime.GOOS == "windows" {
			if r.f.Status != finding.Unknown || r.dials != 0 {
				t.Errorf("%s: status %s, dials %d, detail %q; want unknown before connecting", k.key, r.f.Status, r.dials, r.f.Detail)
			}
			continue
		}
		if r.f.Status != finding.Unknown || r.dials != 1 ||
			!strings.Contains(r.f.Evidence+r.f.Detail, "@revoked") {
			t.Errorf("%s: status %s, dials %d, evidence %q, detail %q; want both files read, one connection and unknown for the @revoked record",
				k.key, r.f.Status, r.dials, r.f.Evidence, r.f.Detail)
		}
	}
}
