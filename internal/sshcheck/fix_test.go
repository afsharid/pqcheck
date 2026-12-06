package sshcheck

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/afsharid/pqcheck/internal/finding"
)

// fakeClient is a FAKE ssh: a small interpreter of the parts of ssh_config
// fix touches, standing in for OpenSSH so these tests run the same on every
// system. It reads <home>/.ssh/config (or the -F file), applies the first
// KexAlgorithms value whose block matches the host (global lines, Host
// patterns, "Match all"), and, like OpenSSH, refuses the whole config when
// any KexAlgorithms line names an algorithm it does not list.
type fakeClient struct {
	home  string
	cfg   string   // the user config it reads; "" means <home>/.ssh/config
	list  []string // ssh -Q kex
	deflt []string // order without any config
	fnone string   // ssh -F none -G: "" works, "fail" exits 255, "noline" prints no kexalgorithms
	spell func(string) string
}

func (fc *fakeClient) userConfig() string {
	if fc.cfg != "" {
		return fc.cfg
	}
	return filepath.Join(fc.home, ".ssh", "config")
}

func (fc *fakeClient) resolve(files []string, host string) ([]string, error) {
	var got []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		active := true
		for _, l := range splitLines(bytes.TrimPrefix(b, []byte(utf8BOM))) {
			kw, at, ok := keyword(l.text)
			if !ok {
				continue
			}
			val := strings.TrimSpace(l.text[at:])
			switch kw {
			case "host":
				active = false
				neg := false
				for _, p := range strings.Fields(val) {
					if strings.HasPrefix(p, "!") {
						neg = neg || wildMatch(p[1:], host)
					} else if wildMatch(p, host) {
						active = true
					}
				}
				active = active && !neg
			case "match":
				active = strings.EqualFold(val, "all")
			case "kexalgorithms":
				tok := strings.Fields(val)[0]
				for _, n := range strings.Split(strings.TrimLeft(tok, "^+-"), ",") {
					if !slices.Contains(fc.list, n) {
						return nil, fmt.Errorf("Bad key exchange algorithm %q", n)
					}
				}
				if active && got == nil {
					names := strings.Split(strings.TrimLeft(tok, "^+-"), ",")
					switch tok[0] {
					case '^':
						got = append(slices.Clone(names), slices.DeleteFunc(slices.Clone(fc.deflt), func(n string) bool { return slices.Contains(names, n) })...)
					case '+':
						got = append(slices.Clone(fc.deflt), names...)
					case '-':
						got = slices.DeleteFunc(slices.Clone(fc.deflt), func(n string) bool { return slices.Contains(names, n) })
					default:
						got = names
					}
				}
			}
		}
	}
	if got == nil {
		got = fc.deflt
	}
	return got, nil
}

func (fc *fakeClient) run(args ...string) (string, string, error) {
	switch {
	case args[0] == "-V":
		return "", "OpenSSH_fake\n", nil
	case args[0] == "-Q":
		return strings.Join(fc.list, "\n") + "\n", "", nil
	case len(args) > 1 && args[0] == "-F" && args[1] == "none":
		switch fc.fnone {
		case "fail":
			return "", "command-line: unsupported option \"none\"", errors.New("exit status 255")
		case "noline":
			return "userknownhostsfile " + filepath.ToSlash(fc.home) + "/.ssh/known_hosts\n", fakeRelease, nil
		}
		return "userknownhostsfile " + filepath.ToSlash(fc.home) + "/.ssh/known_hosts\nkexalgorithms " + strings.Join(fc.deflt, ",") + "\n", fakeRelease, nil
	}
	var files []string
	if i := slices.Index(args, "-F"); i >= 0 {
		if !exists(args[i+1]) {
			return "", "Can't open user config file", errors.New("exit status 255")
		}
		files = []string{args[i+1]}
	} else if exists(fc.userConfig()) {
		files = []string{fc.userConfig()}
	}
	kex, err := fc.resolve(files, args[len(args)-1])
	if err != nil {
		return "", err.Error(), errors.New("exit status 255")
	}
	e := fakeRelease
	for _, f := range files {
		if fc.spell != nil {
			e += readPrefix + fc.spell(f) + "\n"
			continue
		}
		e += readPrefix + filepath.ToSlash(f) + "\n"
	}
	return "kexalgorithms " + strings.Join(kex, ",") + "\n", e, nil
}

var (
	classicalFirst = []string{"curve25519-sha256", "mlkem768x25519-sha256", "ecdh-sha2-nistp256"}
	withHybrid     = []string{"curve25519-sha256", "ecdh-sha2-nistp256", "mlkem768x25519-sha256", "sntrup761x25519-sha512"}
	noHybrid       = []string{"curve25519-sha256", "ecdh-sha2-nistp256"}
)

// fakeHome installs FAKE clients that share one temporary home, which is
// also the account's home. It returns the home.
func fakeHome(t *testing.T, clients map[string]*fakeClient) string {
	t.Helper()
	home := t.TempDir()
	fakeAccountHome(t, home)
	setEnvHome(t, home)
	for _, fc := range clients {
		fc.home = home
	}
	old := runSSH
	runSSH = func(_ context.Context, path string, args ...string) ([]byte, []byte, error) {
		fc, ok := clients[path]
		if !ok {
			t.Fatalf("unexpected client %s", path)
		}
		o, e, err := fc.run(args...)
		return []byte(o), []byte(e), err
	}
	t.Cleanup(func() { runSSH = old })
	return home
}

// setEnvHome points HOME and USERPROFILE at dir: fix refuses to show,
// write or restore a user config outside the environment home.
func setEnvHome(t *testing.T, dir string) {
	t.Helper()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
}

func oneFake(t *testing.T) (home string, fx Fixer, out *strings.Builder) {
	home = fakeHome(t, map[string]*fakeClient{"/fake/bin/ssh": {list: withHybrid, deflt: classicalFirst}})
	out = &strings.Builder{}
	n := 0
	fx = Fixer{Clients: []string{"/fake/bin/ssh"}, Out: out, Now: func() time.Time {
		n++
		return time.Date(2026, 12, 3, 12, 0, n, 0, time.UTC)
	}}
	return home, fx, out
}

func status(t *testing.T, fx Fixer) finding.Status {
	t.Helper()
	fs := Audit(context.Background(), Options{Clients: fx.Clients, ConfigFile: fx.ConfigFile})
	return fs[0].Status
}

func tree(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		fi, _ := d.Info()
		data, _ := os.ReadFile(p)
		fmt.Fprintf(&b, "%s %v %x\n", p, fi.Mode(), data)
		return nil
	})
	return b.String()
}

// roundtrip runs audit unprotected -> fix --apply -> audit capable ->
// fix --undo -> the home byte for byte as before.
func roundtrip(t *testing.T, home string, fx Fixer, out *strings.Builder) []byte {
	t.Helper()
	ctx := context.Background()
	before := tree(t, home)
	if s := status(t, fx); s != finding.Unprotected {
		t.Fatalf("before: %s", s)
	}
	if code := fx.Apply(ctx); code != FixExitOK {
		t.Fatalf("apply exit %d:\n%s", code, out)
	}
	for _, want := range []string{"after:   [capable]", "(capable); to prove what a host negotiates, run `pqcheck verify ssh <host>`"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("apply output lacks %q:\n%s", want, out)
		}
	}
	cfg := filepath.Join(home, ".ssh", "config")
	if fx.ConfigFile != "" {
		cfg = fx.ConfigFile
	}
	written, _ := os.ReadFile(cfg)
	if s := status(t, fx); s != finding.Capable {
		t.Fatalf("after apply: %s\n%s", s, out)
	}
	if code := fx.Undo(ctx); code != FixExitOK {
		t.Fatalf("undo exit %d:\n%s", code, out)
	}
	if after := tree(t, home); after != before {
		t.Fatalf("after undo the home differs\nbefore:\n%s\nafter:\n%s\n%s", before, after, out)
	}
	return written
}

func writeCfg(t *testing.T, home, body string) string {
	return writeFile(t, filepath.Join(home, ".ssh", "config"), body)
}

// FAKE ssh. No user config: fix creates ~/.ssh (0700) and config (0600),
// undo removes both.
func TestFixFakeNoFile(t *testing.T) {
	home, fx, out := oneFake(t)
	written := roundtrip(t, home, fx, out)
	if string(written) != "Host *\n    KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512\n" {
		t.Fatalf("written %q", written)
	}
	if exists(filepath.Join(home, ".ssh")) {
		t.Fatal(".ssh left behind")
	}
}

func TestFixFakeModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	home, fx, out := oneFake(t)
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for p, want := range map[string]os.FileMode{filepath.Join(home, ".ssh"): 0o700, filepath.Join(home, ".ssh", "config"): 0o600} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v %v, want %v", p, fi.Mode(), err, want)
		}
	}
	// An existing file keeps its mode, and so does its backup.
	home2, fx2, out2 := oneFake(t)
	cfg := writeCfg(t, home2, "KexAlgorithms curve25519-sha256\n")
	os.Chmod(cfg, 0o640)
	if code := fx2.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("exit %d\n%s", code, out2)
	}
	baks := listDir(t, filepath.Join(home2, ".ssh", backupDir), func(n string) bool { return strings.HasSuffix(n, ".bak") })
	for _, p := range append(baks, cfg) {
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o640 {
			t.Errorf("%s mode %v", p, fi.Mode())
		}
	}
}

// FAKE ssh. Each existing layout round-trips, with the expected new text.
func TestFixFakeLayouts(t *testing.T) {
	const h = "mlkem768x25519-sha256,sntrup761x25519-sha512"
	for name, c := range map[string]struct{ old, want string }{
		"global line": {
			"KexAlgorithms curve25519-sha256\nHost foo\n    KexAlgorithms ecdh-sha2-nistp256\n",
			"KexAlgorithms " + h + ",curve25519-sha256\nHost foo\n    KexAlgorithms ecdh-sha2-nistp256\n"},
		"global caret with =": {
			"KexAlgorithms=^curve25519-sha256 # mine\n",
			"KexAlgorithms=^" + h + ",curve25519-sha256 # mine\n"},
		"Host * with line": {
			"Host foo\n    KexAlgorithms ecdh-sha2-nistp256\nHost *\n    KexAlgorithms curve25519-sha256\n    User me\n",
			"Host foo\n    KexAlgorithms ecdh-sha2-nistp256\nHost *\n    KexAlgorithms " + h + ",curve25519-sha256\n    User me\n"},
		"Host * last, no line, classical default": {
			"Host foo\n    KexAlgorithms ecdh-sha2-nistp256\nHost *\n\tUser me\n",
			"Host foo\n    KexAlgorithms ecdh-sha2-nistp256\nHost *\n\tUser me\n\tKexAlgorithms ^" + h + "\n"},
		"no Host *, named block": {
			"Host foo\n    KexAlgorithms ecdh-sha2-nistp256\n",
			"Host foo\n    KexAlgorithms ecdh-sha2-nistp256\n\nHost *\n    KexAlgorithms ^" + h + "\n"},
		"Host * first, then named": {
			"Host *\n    User me\nHost foo\n    KexAlgorithms ecdh-sha2-nistp256\n",
			"Host *\n    User me\nHost foo\n    KexAlgorithms ecdh-sha2-nistp256\n\nHost *\n    KexAlgorithms ^" + h + "\n"},
		"no blocks": {
			"User me\n",
			"User me\nKexAlgorithms ^" + h + "\n"},
		"CRLF": {
			"Host foo\r\n    User x\r\nHost *\r\n    KexAlgorithms curve25519-sha256\r\n",
			"Host foo\r\n    User x\r\nHost *\r\n    KexAlgorithms " + h + ",curve25519-sha256\r\n"},
		"CRLF append": {
			"Host foo\r\n    User x\r\n",
			"Host foo\r\n    User x\r\n\r\nHost *\r\n    KexAlgorithms ^" + h + "\r\n"},
		"no final newline": {
			"Host foo\n    User x",
			"Host foo\n    User x\n\nHost *\n    KexAlgorithms ^" + h + "\n"},
		"no final newline, in place": {
			"KexAlgorithms curve25519-sha256",
			"KexAlgorithms " + h + ",curve25519-sha256"},
		"BOM": {
			utf8BOM + "KexAlgorithms curve25519-sha256\n",
			utf8BOM + "KexAlgorithms " + h + ",curve25519-sha256\n"},
		"negated Host *": {
			"Host * !foo\n    User me\n",
			"Host * !foo\n    User me\n\nHost *\n    KexAlgorithms ^" + h + "\n"},
	} {
		t.Run(name, func(t *testing.T) {
			home, fx, out := oneFake(t)
			writeCfg(t, home, c.old)
			if got := roundtrip(t, home, fx, out); string(got) != c.want {
				t.Fatalf("written\n%q\nwant\n%q", got, c.want)
			}
		})
	}
}

// FAKE ssh. A named host that used the default order must offer a hybrid
// first after the write, or the write is rolled back: the line pqcheck
// rewrote applies to the default only, and this host's own block still
// sets the classical order.
func TestFixFakeConfirmDefaultHostLeftClassical(t *testing.T) {
	home, fx, out := oneFake(t)
	writeCfg(t, home, "Host ad\n    KexAlgorithms curve25519-sha256\nHost *\n    KexAlgorithms curve25519-sha256\n")
	before := tree(t, home)
	if code := fx.Apply(context.Background()); code != FixExitNotDone {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if tree(t, home) != before {
		t.Fatalf("the write was not rolled back\n%s", out)
	}
	for _, want := range []string{"rolled back", "host ad"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}
}

// FAKE ssh. fx.confirm alone (editConfig need not run) fails on a named
// host that used the default and is not hybrid-first after the write.
// checkedHosts collects that host even when the file names it only in a
// negation and more than maxHosts other hosts come first.
func TestFixFakeConfirmCatchesExcludedHost(t *testing.T) {
	var blocks strings.Builder
	for i := 1; i <= 35; i++ {
		fmt.Fprintf(&blocks, "Host h%d\n    User u\n", i)
	}
	blocks.WriteString("Host * !ad\n    User v\nMatch host web.example\n    User w\nMatch !host solo.example\n    User x\n")
	got := checkedHosts([]byte(blocks.String()))
	for _, h := range []string{"ad", "solo.example"} {
		if !slices.Contains(got, h) {
			t.Fatalf("checkedHosts dropped %s: %q", h, got)
		}
	}
	if len(got) > maxHosts {
		t.Fatalf("checkedHosts returned %d names, the limit is %d", len(got), maxHosts)
	}
	home, fx, _ := oneFake(t)
	writeCfg(t, home, "Host * !ad\n    KexAlgorithms ^mlkem768x25519-sha256\n")
	p := FixPlan{Target: filepath.Join(home, ".ssh", "config"), Clients: fx.Clients,
		defaults: map[string][]string{fx.Clients[0]: classicalFirst},
		hosts:    map[string]map[string][]string{fx.Clients[0]: {"ad": classicalFirst}},
	}
	if _, _, err := fx.confirm(context.Background(), p); err == nil || !strings.Contains(err.Error(), "host ad") {
		t.Fatalf("confirm: %v", err)
	}
}

// checkedHosts keeps negated names first, but the maxHosts bound holds
// for them too: 35 negated names must not all survive the cut.
func TestCheckedHostsCapsNegated(t *testing.T) {
	var b strings.Builder
	b.WriteString("Host *")
	for i := 1; i <= 35; i++ {
		fmt.Fprintf(&b, " !h%d", i)
	}
	b.WriteString("\n")
	got := checkedHosts([]byte(b.String()))
	if len(got) != maxHosts {
		t.Fatalf("checkedHosts returned %d names, the limit is %d", len(got), maxHosts)
	}
	if got[0] != "h1" || got[maxHosts-1] != "h32" {
		t.Fatalf("kept %q", got)
	}
}

// literalHosts reads a Match criterion's space-separated argument
// (Match host app.example,!two.example, Match !host x,
// Match originalhost a,b). A Match or Host line carrying a quote or a
// backslash is refused by editConfig's line allowlist, so literalHosts
// never strips one.
func TestLiteralHostsMatchForms(t *testing.T) {
	cfg := "Host one.example !ad\n" +
		"Match host app.example,!two.example\n    User u\n" +
		"Match !host skip.example\n    User v\n" +
		"Match originalhost a.example,b.example\n    User w\n" +
		"Match host c.example,d.example\n    User x\n"
	names, negated := literalHosts([]byte(cfg))
	for _, h := range []string{"one.example", "ad", "app.example", "two.example", "skip.example", "a.example", "b.example", "c.example", "d.example"} {
		if !slices.Contains(names, h) {
			t.Errorf("names lacks %s: %q", h, names)
		}
	}
	for _, h := range []string{"ad", "two.example", "skip.example"} {
		if !negated[h] {
			t.Errorf("negated lacks %s", h)
		}
	}
	for _, h := range []string{"one.example", "app.example", "a.example", "b.example", "c.example", "d.example"} {
		if negated[h] {
			t.Errorf("%s wrongly negated", h)
		}
	}
	// Quoted Host or Match forms are refused for the whole file, not
	// partially read: the real client reads them. A Match line with '='
	// is refused too: OpenSSH 9.2p1 splits every '=' off a criterion
	// (Match !localuser=nosuch=host app.example still applies), so no
	// '='-bearing Match line is a safe form to edit around.
	for _, body := range []string{
		"Host one.example \"!ad\"\n",
		"Match host \"app.example,db.example\"\n    User u\n",
		"Match host=\"app.example,db.example\"\n    User u\n",
		"Match host 'app.example,db.example'\n    User u\n",
		"Match \"host\" app.example\n    User u\n",
		"Match 'host' app.example\n    User u\n",
		"Match host=app.example\n    User u\n",
		"Match=all\n    User u\n",
		"Match !localuser=nosuch=host app.example\n    User u\n",
		"Match host=app.example=all\n    User u\n",
		"Match final=host app.example\n    User u\n",
		// The fake audit reports "canonical" as invocation-dependent
		// before fix reads the file, so this form reaches editConfig
		// only through the direct call here.
		"Match canonical=host app.example\n    User u\n",
	} {
		if _, _, err := editConfig([]byte(body), withHybrid); !errors.Is(err, errEdit) {
			t.Errorf("editConfig(%q) = %v, want errEdit", body, err)
		}
	}
}

// FAKE ssh. fix --apply reports how many of the file's named hosts it
// checked, split into hybrid and stayed-classical, and what it did not
// check: Include files, wildcard host patterns, and names past the
// 32-host limit.
func TestFixFakeApplyHostScope(t *testing.T) {
	// No named hosts.
	home, fx, out := oneFake(t)
	writeCfg(t, home, "KexAlgorithms curve25519-sha256\n")
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if !strings.Contains(out.String(), "named hosts: 0 hybrid, 0 stayed classical (this file only; Include files, wildcard patterns, and hosts past 32 are not checked)") {
		t.Fatalf("output:\n%s", out)
	}
	// Two named hosts, both hybrid after the write.
	home, fx, out = oneFake(t)
	writeCfg(t, home, "KexAlgorithms curve25519-sha256\nHost foo\n    User a\nHost bar\n    User b\n")
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if !strings.Contains(out.String(), "named hosts: 2 hybrid, 0 stayed classical (this file only; Include files, wildcard patterns, and hosts past 32 are not checked)") {
		t.Fatalf("output:\n%s", out)
	}
	// An Include line, two wildcard patterns, and 35 named hosts of
	// which the bound checks 32.
	var b strings.Builder
	b.WriteString("Include sub\nKexAlgorithms curve25519-sha256\nHost *.corp\n    User a\nMatch host *.example\n    User b\n")
	for i := 1; i <= 35; i++ {
		fmt.Fprintf(&b, "Host h%d\n    User u%d\n", i, i)
	}
	home, fx, out = oneFake(t)
	writeCfg(t, home, b.String())
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	want := "named hosts: 32 hybrid, 0 stayed classical; not checked in this file: hosts in 1 Include line(s), 2 wildcard pattern(s), 3 named host(s) past the 32-host limit (Include files, wildcard patterns, and hosts past 32 are not checked)"
	if !strings.Contains(out.String(), want) {
		t.Fatalf("output lacks %q:\n%s", want, out)
	}
}

// FAKE ssh. A named block with settings of its own keeps them, and the
// outcome names it as one host that stayed classical while the summary
// claims only the default.
func TestFixFakeNamedHostUnchanged(t *testing.T) {
	home, fx, out := oneFake(t)
	writeCfg(t, home, "Host foo\n    KexAlgorithms ecdh-sha2-nistp256\nHost *\n    KexAlgorithms curve25519-sha256\n")
	fc := &fakeClient{home: home, list: withHybrid, deflt: classicalFirst}
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if got, _ := fc.resolve([]string{fc.userConfig()}, "foo"); !slices.Equal(got, []string{"ecdh-sha2-nistp256"}) {
		t.Fatalf("foo: %q", got)
	}
	for _, want := range []string{
		"host foo: ecdh-sha2-nistp256 (unchanged; has its own setting)",
		"named hosts: 0 hybrid, 1 stayed classical",
		"while 1 named host stayed classical",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out.String(), "ssh is now set to offer a hybrid exchange first") {
		t.Fatalf("unscoped capable sentence while a named host stayed classical:\n%s", out)
	}
}

// FAKE ssh. The "no change" path names a host that keeps its own
// classical order too, and a file the allowlist would refuse is left
// with its named hosts unchecked — still exit 0, never "0 hybrid".
func TestFixFakeNothingNamedClassical(t *testing.T) {
	// A named host with its own classical order while the default is
	// already hybrid-first.
	home, fx, out := oneFake(t)
	writeCfg(t, home, "Host foo\n    KexAlgorithms ecdh-sha2-nistp256\nHost *\n    KexAlgorithms ^mlkem768x25519-sha256\n")
	before := tree(t, home)
	for _, run := range map[string]func(context.Context) int{"fix": fx.Show, "fix --apply": fx.Apply} {
		if code := run(context.Background()); code != FixExitOK {
			t.Fatalf("exit %d\n%s", code, out)
		}
	}
	if tree(t, home) != before {
		t.Fatal("no-change path wrote something")
	}
	for _, want := range []string{
		"host foo: ecdh-sha2-nistp256 (unchanged; has its own setting)",
		"named hosts: 0 hybrid, 1 stayed classical",
		"while 1 named host stayed classical",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out.String(), "every client that reads it is already set") {
		t.Fatalf("unscoped capable sentence while a named host stayed classical:\n%s", out)
	}
	// A file the allowlist would refuse still reports no change — exit
	// 0 — but its named hosts were not checked.
	home, fx, out = oneFake(t)
	writeCfg(t, home, "Host \"foo\"\n    KexAlgorithms ecdh-sha2-nistp256\nHost *\n    KexAlgorithms ^mlkem768x25519-sha256\n")
	before = tree(t, home)
	for _, run := range map[string]func(context.Context) int{"fix": fx.Show, "fix --apply": fx.Apply} {
		if code := run(context.Background()); code != FixExitOK {
			t.Fatalf("exit %d\n%s", code, out)
		}
	}
	if tree(t, home) != before {
		t.Fatal("no-change path wrote something")
	}
	if !strings.Contains(out.String(), "named hosts: not checked (line 1 has a backslash or a quote on a Host line)") {
		t.Fatalf("output lacks the not-checked line:\n%s", out)
	}
	if strings.Contains(out.String(), "0 hybrid, 0 stayed classical") {
		t.Fatalf("output claims a check that did not run:\n%s", out)
	}
}

// FAKE ssh. A deadline inside the named-host scan refuses the fix, the
// rc4 answer: the check could not run, so fix and fix --apply exit 1 —
// never the "no change" the file's unchecked named hosts give without
// the error.
func TestFixFakeNamedHostsDeadlineRefuses(t *testing.T) {
	home, fx, out := oneFake(t)
	writeCfg(t, home, "Host a.example\n    User me\nHost *\n    KexAlgorithms ^mlkem768x25519-sha256\n")
	inner := runSSH
	runSSH = func(ctx context.Context, path string, args ...string) ([]byte, []byte, error) {
		if len(args) > 0 && args[len(args)-1] == "a.example" {
			<-ctx.Done()
			return nil, nil, ctx.Err()
		}
		return inner(ctx, path, args...)
	}
	for _, run := range map[string]func(context.Context) int{"fix": fx.Show, "fix --apply": fx.Apply} {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		code := run(ctx)
		cancel()
		if code != FixExitNotDone {
			t.Fatalf("exit %d, want %d\n%s", code, FixExitNotDone, out)
		}
	}
	for _, want := range []string{"no automatic change:", "cannot read the settings of host a.example", "context deadline exceeded"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out.String(), "named hosts: not checked") {
		t.Fatalf("a refused plan reported the named-hosts line:\n%s", out)
	}
}

// FAKE ssh. fix runs no audit named-host check: the before findings
// carry no named_hosts field, and each named host is resolved exactly
// once — by fix's own scope pass — never a second time for audit.
func TestFixFakePlanRunsNoAuditNamedCheck(t *testing.T) {
	home, fx, _ := oneFake(t)
	writeCfg(t, home, "Host a.example\n    KexAlgorithms curve25519-sha256\nHost b.example\n    KexAlgorithms ecdh-sha2-nistp256\n")
	var calls [][]string
	inner := runSSH
	runSSH = func(ctx context.Context, path string, args ...string) ([]byte, []byte, error) {
		calls = append(calls, append([]string{path}, args...))
		return inner(ctx, path, args...)
	}
	plans, err := fx.Plan(context.Background())
	if err != nil || len(plans) != 1 || plans[0].State != FixPlanned {
		t.Fatalf("plans %+v, %v", plans, err)
	}
	for _, f := range plans[0].Before {
		if f.NamedHosts != nil {
			t.Fatalf("fix carries audit's named hosts: %+v", f.NamedHosts)
		}
	}
	seen := map[string]int{}
	for _, c := range calls {
		if slices.Contains(c, "-G") {
			seen[c[len(c)-1]]++
		}
	}
	if seen["a.example"] != 1 || seen["b.example"] != 1 {
		var runs []string
		for _, c := range calls {
			runs = append(runs, strings.Join(c, " "))
		}
		t.Fatalf("named hosts resolved %v; all runs %q", seen, runs)
	}
}

// FAKE ssh. `fix` without flags writes nothing, not even a temporary file.
func TestFixFakeShowWritesNothing(t *testing.T) {
	for _, body := range []string{"", "KexAlgorithms curve25519-sha256\n"} {
		home, fx, out := oneFake(t)
		if body != "" {
			writeCfg(t, home, body)
		}
		before := tree(t, home)
		if code := fx.Show(context.Background()); code != FixExitOK {
			t.Fatalf("exit %d\n%s", code, out)
		}
		if tree(t, home) != before {
			t.Fatal("fix without --apply changed the home")
		}
		if !strings.Contains(out.String(), "+++ b/") || !strings.Contains(out.String(), "mlkem768x25519-sha256,sntrup761x25519-sha512") {
			t.Fatalf("no diff:\n%s", out)
		}
	}
}

// FAKE ssh. Two clients read one file and one lists no hybrid: no change.
func TestFixFakeSharedFileWithoutCommonHybrid(t *testing.T) {
	home := fakeHome(t, map[string]*fakeClient{
		"/a/bin/ssh": {list: withHybrid, deflt: classicalFirst},
		"/b/bin/ssh": {list: noHybrid, deflt: noHybrid},
	})
	writeCfg(t, home, "Host *\n    KexAlgorithms curve25519-sha256\n")
	out := &strings.Builder{}
	fx := Fixer{Clients: []string{"/a/bin/ssh", "/b/bin/ssh"}, Out: out}
	before := tree(t, home)
	for _, run := range []func(context.Context) int{fx.Show, fx.Apply} {
		if code := run(context.Background()); code != FixExitNotDone {
			t.Fatalf("exit %d\n%s", code, out)
		}
	}
	if tree(t, home) != before || !strings.Contains(out.String(), "no hybrid exchange is listed by every client") || !strings.Contains(out.String(), "/b/bin/ssh lists no hybrid") {
		t.Fatalf("changed or wrong reason:\n%s", out)
	}
	// --ssh /a still counts /b, which reads the same file.
	out.Reset()
	fx.SSH = "/a/bin/ssh"
	if code := fx.Apply(context.Background()); code != FixExitNotDone || tree(t, home) != before {
		t.Fatalf("--ssh: exit %d\n%s", code, out)
	}
}

// FAKE ssh. "Match all" sets the default before the appended block, so
// the client still reports unprotected: the write is rolled back.
func TestFixFakeRollback(t *testing.T) {
	home, fx, out := oneFake(t)
	writeCfg(t, home, "Match all\n    KexAlgorithms curve25519-sha256\n")
	before := tree(t, home)
	if code := fx.Apply(context.Background()); code != FixExitNotDone {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if tree(t, home) != before {
		t.Fatalf("not restored\n%s", out)
	}
	if !strings.Contains(out.String(), "rolled back") || !strings.Contains(out.String(), "KexAlgorithms ^mlkem768x25519-sha256") {
		t.Fatalf("output:\n%s", out)
	}
}

// FAKE ssh. A file changed after --apply is not overwritten by --undo.
func TestFixFakeUndoAfterManualEdit(t *testing.T) {
	home, fx, out := oneFake(t)
	writeCfg(t, home, "KexAlgorithms curve25519-sha256\n")
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	edited := writeCfg(t, home, "# mine now\n")
	if code := fx.Undo(context.Background()); code != FixExitNotDone {
		t.Fatalf("undo exit %d\n%s", code, out)
	}
	if got, _ := os.ReadFile(edited); string(got) != "# mine now\n" || !strings.Contains(out.String(), "changed after pqcheck wrote it") || !strings.Contains(out.String(), ".bak") {
		t.Fatalf("got %q\n%s", got, out)
	}
}

// FAKE ssh. Undo without a backup is an error; two applies undo in turn.
func TestFixFakeUndoChain(t *testing.T) {
	home, fx, out := oneFake(t)
	if code := fx.Undo(context.Background()); code != FixExitNotDone || !strings.Contains(out.String(), "no pqcheck backup found") {
		t.Fatalf("no backup: exit %d\n%s", code, out)
	}
	orig := "Host x\n    User y\nHost *\n    KexAlgorithms curve25519-sha256\n"
	cfg := writeCfg(t, home, orig)
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("apply: %d\n%s", code, out)
	}
	first, _ := os.ReadFile(cfg)
	// Make it classical again by hand, then apply a second time. The hand
	// edit also adds a comment, so it is neither what apply 1 wrote nor
	// the original (a file with the original's bytes is already undone).
	second := strings.Replace(string(first), "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,", "KexAlgorithms ", 1) + "# by hand\n"
	writeCfg(t, home, second)
	if code := fx.Apply(context.Background()); code != FixExitOK {
		t.Fatalf("apply 2: %d\n%s", code, out)
	}
	if code := fx.Undo(context.Background()); code != FixExitOK {
		t.Fatalf("undo 2: %d\n%s", code, out)
	}
	if got, _ := os.ReadFile(cfg); string(got) != second {
		t.Fatalf("undo 2 gave %q", got)
	}
	// The file is the hand edit, not what apply 1 wrote: undo 1 refuses.
	if code := fx.Undo(context.Background()); code != FixExitNotDone {
		t.Fatalf("undo 1 over a hand edit: %d\n%s", code, out)
	}
	writeCfg(t, home, string(first))
	if code := fx.Undo(context.Background()); code != FixExitOK {
		t.Fatalf("undo 1: %d\n%s", code, out)
	}
	if got, _ := os.ReadFile(cfg); string(got) != orig {
		t.Fatalf("undo 1 gave %q", got)
	}
	if exists(filepath.Join(home, ".ssh", backupDir)) {
		t.Fatal("backup directory left after the last undo")
	}
}

// FAKE ssh. A symlinked config (a dotfiles setup) is never written.
func TestFixFakeSymlinkTarget(t *testing.T) {
	home, fx, out := oneFake(t)
	real := writeFile(t, filepath.Join(t.TempDir(), "dotfiles", "ssh_config"), "KexAlgorithms curve25519-sha256\n")
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	symlinkOrSkip(t, real, filepath.Join(home, ".ssh", "config"))
	before, beforeReal := tree(t, home), tree(t, filepath.Dir(real))
	if code := fx.Apply(context.Background()); code != FixExitNotDone {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if tree(t, home) != before || tree(t, filepath.Dir(real)) != beforeReal || !strings.Contains(out.String(), "symlink") || !strings.Contains(out.String(), "+++ b/") {
		t.Fatalf("written or no diff:\n%s", out)
	}
	// A symlinked .ssh directory too.
	home2, fx2, out2 := oneFake(t)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "config"), "KexAlgorithms curve25519-sha256\n")
	symlinkOrSkip(t, dir, filepath.Join(home2, ".ssh"))
	before2 := tree(t, dir)
	if code := fx2.Apply(context.Background()); code != FixExitNotDone || !strings.Contains(out2.String(), "symlink") || tree(t, dir) != before2 {
		t.Fatalf(".ssh symlink: exit %d\n%s", code, out2)
	}
}

// symlinkOrSkip makes a symlink. Windows needs a privilege or developer
// mode for it; without one the test is skipped there, never elsewhere.
func symlinkOrSkip(t *testing.T, oldname, newname string) {
	t.Helper()
	if err := os.Symlink(oldname, newname); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("no symlink on this Windows: %v", err)
		}
		t.Fatal(err)
	}
}

// Every system. The modes os.Lstat gives a Windows junction are not a
// plain directory: ModeIrregular without ModeDir (Go 1.23 and later, the
// default for go.mod's go 1.26) and ModeSymlink (GODEBUG winsymlink=0).
// TestFixFakeJunctionTarget makes a real junction where Windows runs.
func TestPlainDir(t *testing.T) {
	for m, want := range map[fs.FileMode]bool{
		fs.ModeDir | 0o700:            true,
		fs.ModeIrregular | 0o666:      false, // junction, Go >= 1.23
		fs.ModeSymlink | 0o666:        false, // junction with winsymlink=0, or a symlink
		fs.ModeDir | fs.ModeIrregular: false,
		0o600:                         false,
	} {
		if got := plainDir(m); got != want {
			t.Errorf("plainDir(%v) = %v, want %v", m, got, want)
		}
	}
}

// FAKE ssh, Windows only. A .ssh that is a junction (a directory mount
// point, which needs no privilege) is not written through.
func TestFixFakeJunctionTarget(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("junctions are a Windows feature")
	}
	home, fx, out := oneFake(t)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "config"), "KexAlgorithms curve25519-sha256\n")
	if b, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(home, ".ssh"), dir).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v %s", err, b)
	}
	before := tree(t, dir)
	if code := fx.Apply(context.Background()); code != FixExitNotDone || !strings.Contains(out.String(), "junction") || tree(t, dir) != before {
		t.Fatalf("junction: exit %d\n%s", code, out)
	}
}

// FAKE ssh. Forms pqcheck does not edit: no write, the manual line shown.
// Every line must fit the allowlist — blank, comment, or a keyword of
// letters and digits followed by a value — and Host, Match and the
// KexAlgorithms target have their own refusals. Each form below parses
// fine for real ssh but pqcheck leaves the file alone.
func TestFixFakeRefusedForms(t *testing.T) {
	for _, c := range []struct{ body, want string }{
		{"KexAlgorithms +curve25519-sha256\n", "above this line"},
		{"KexAlgorithms -ecdh-sha2-nistp256\n", "above this line"},
		{"\"Host\" foo\n", "does not start with a keyword"},
		{"\"KexAlgorithms\" curve25519-sha256\n", "does not start with a keyword"},
		{"\"User\" alice\n", "does not start with a keyword"},
		{"\"\" Host foo\n", "does not start with a keyword"},
		{"Ho\"st\" foo\n", "after the keyword"},
		{"=Host * !foo\n    KexAlgorithms curve25519-sha256\n", "does not start with a keyword"},
		{"=Match all\n    KexAlgorithms curve25519-sha256\n", "does not start with a keyword"},
		{"  =KexAlgorithms curve25519-sha256\n", "does not start with a keyword"},
		{"Host * !foo\n    KexAlgorithms curve25519-sha256\n", "negated Host * block"},
		{"Host !foo *\n    KexAlgorithms curve25519-sha256\n", "negated Host * block"},
		{"Host * foo !bar\n    KexAlgorithms curve25519-sha256\n", "mixes \"*\" with other patterns"},
		{"Host \"*\"\n    KexAlgorithms curve25519-sha256\n", "a backslash or a quote on a Host line"},
		{"Host \"*\" \"!foo\"\n    KexAlgorithms curve25519-sha256\n", "a backslash or a quote on a Host line"},
		{"Host \\*\n", "a backslash or a quote on a Host line"},
		{"Host * =!ad\n", "'=' in a Host line"},
		{"Host *=!ad\n", "'=' in a Host line"},
		{"Host a=b\n", "'=' in a Host line"},
		{"Host = = * !ad\n", "a second '='"},
		{"Host #comment\n", "has no value"},
		{"Host   \n", "has no value"},
		{"Host = \n", "has no value"},
		{"User #comment\n", "has no value"},
		{"Match host \"app.example,db.example\"\n", "a backslash or a quote on a Match line"},
		{"Match host=\"app.example,db.example\"\n", "a backslash or a quote on a Match line"},
		{"Match host 'app.example,db.example'\n", "a backslash or a quote on a Match line"},
		{"Match \"host\" app.example\n", "a backslash or a quote on a Match line"},
		{"Match 'host' app.example\n", "a backslash or a quote on a Match line"},
		{"Match host=\n", "has '=' on a Match line"},
		{"Match host =app.example\n", "has '=' on a Match line"},
		{"Match host=app.example\n", "has '=' on a Match line"},
		{"Match=all\n    User a\n", "has '=' on a Match line"},
		{"Match !localuser=nosuch=host app.example\n", "has '=' on a Match line"},
		{"Match host=app.example=all\n", "has '=' on a Match line"},
		{"Match originalhost=app.example=all\n", "has '=' on a Match line"},
		{"Match final=host app.example\n", "has '=' on a Match line"},
		{"Match host app\\example\n", "a backslash or a quote on a Match line"},
		{"KexAlgorithms curve25519-sha256\x0c\n", "a control character"},
		{"KexAlgorithms curve25519-sha256,sntrup761x25519-sha512\x0c\n", "a control character"},
		{"Host a\t\vb\nUser a\nKexAlgorithms curve25519-sha256\n", "non-ASCII or control character on a Host line"},
		{"Host bar\x0bfoo\n    User a\nKexAlgorithms curve25519-sha256\n", "non-ASCII or control character on a Host line"},
		{"Host bar\xc2\xa0foo\n    User a\nKexAlgorithms curve25519-sha256\n", "non-ASCII or control character on a Host line"},
		{"Match host bar\x0bfoo\n    User a\nKexAlgorithms curve25519-sha256\n", "non-ASCII or control character on a Match line"},
		{"Host * foo\n    KexAlgorithms curve25519-sha256\n", "mixes \"*\" with other patterns"},
		{"Host\rfoo\n", "carriage return"},
		{"User alice\x00\n", "NUL"},
	} {
		home, fx, out := oneFake(t)
		writeCfg(t, home, c.body)
		before := tree(t, home)
		code := fx.Apply(context.Background())
		if tree(t, home) != before {
			t.Fatalf("%q written", c.body)
		}
		if code != FixExitNotDone || !strings.Contains(out.String(), "no automatic change") || !strings.Contains(out.String(), "KexAlgorithms ^mlkem768x25519-sha256") || !strings.Contains(out.String(), c.want) {
			t.Errorf("%q: exit %d\n%s", c.body, code, out)
		}
	}
	// Forms the fake ssh itself refuses at -G (a KexAlgorithms name it
	// does not list) are refused by editConfig directly.
	for _, body := range []string{
		"KexAlgorithms curve25519-sha256 ,ecdh-sha2-nistp256\n",
		"KexAlgorithms \"curve25519-sha256\"\n",
		"KexAlgorithms 'curve25519-sha256'\n",
		"KexAlgorithms curve25519-sha256\\\n",
	} {
		if _, _, err := editConfig([]byte(body), withHybrid); !errors.Is(err, errEdit) {
			t.Errorf("editConfig(%q) = %v, want errEdit", body, err)
		}
	}
}

// FAKE ssh. Already capable: nothing to do, exit 0, nothing written.
func TestFixFakeNothingToDo(t *testing.T) {
	home, fx, out := oneFake(t)
	writeCfg(t, home, "KexAlgorithms mlkem768x25519-sha256\n")
	before := tree(t, home)
	if code := fx.Apply(context.Background()); code != FixExitOK || tree(t, home) != before || !strings.Contains(out.String(), "no change") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, want := range []string{"before:  [capable]", "already set to offer a hybrid exchange first (capable)", "pqcheck verify ssh <host>"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}
}

// FAKE ssh. The account database names one home, the client reports
// another, and no config exists yet.
//
// POSIX: OpenSSH takes both from getpwuid, so a difference means pqcheck
// misreads something; homeFor refuses and nothing is written anywhere.
// Windows: the difference is expected (Git's ssh follows $HOME, db_home:
// env), so the home the client reports wins: the file is created under it,
// where the client then reports reading it, and nothing under the account
// database's home.
func TestFixFakeForeignHome(t *testing.T) {
	home, fx, out := oneFake(t)
	other := t.TempDir()
	lookupAccountHome = func() (string, error) { return other, nil }
	beforeHome, beforeOther := tree(t, home), tree(t, other)
	code := fx.Apply(context.Background())
	if tree(t, other) != beforeOther {
		t.Fatalf("something was written under the account database's home\n%s", out)
	}
	if scanGOOS == "windows" {
		if code != FixExitOK || !exists(filepath.Join(home, ".ssh", "config")) {
			t.Fatalf("Windows: exit %d, want the file under the client's home\n%s", code, out)
		}
		return
	}
	if code != FixExitNotDone || tree(t, home) != beforeHome || !strings.Contains(out.String(), "account database gives") {
		t.Fatalf("POSIX: exit %d, want a refusal and nothing written\n%s", code, out)
	}
}

// FAKE ssh, every system. The client reports reading <third>/.ssh/config,
// which is under neither the account's home nor the home the client
// reports: --apply refuses, exits 1 and creates nothing.
func TestFixFakeObservedConfigOutsideHomes(t *testing.T) {
	third := t.TempDir()
	cfg := writeFile(t, filepath.Join(third, ".ssh", "config"), "KexAlgorithms curve25519-sha256\n")
	fc := &fakeClient{list: withHybrid, deflt: classicalFirst}
	home := fakeHome(t, map[string]*fakeClient{"/fake/bin/ssh": fc})
	fc.cfg = cfg
	setEnvHome(t, third) // past the environment home check, to checkTarget
	out := &strings.Builder{}
	fx := Fixer{Clients: []string{"/fake/bin/ssh"}, Out: out}
	beforeHome, beforeThird := tree(t, home), tree(t, third)
	if code := fx.Apply(context.Background()); code != FixExitNotDone {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if tree(t, home) != beforeHome || tree(t, third) != beforeThird {
		t.Fatalf("something was written\n%s", out)
	}
	if !strings.Contains(out.String(), "not the home directory of this account or of the ssh clients") {
		t.Fatalf("reason:\n%s", out)
	}
}

// orderCase plans with FAKE clients sharing one home and returns the
// hybrids of the one plan and the printed plan.
func orderCase(t *testing.T, config string, clients ...*fakeClient) ([]string, string) {
	t.Helper()
	m := map[string]*fakeClient{}
	var paths []string
	for i, fc := range clients {
		p := fmt.Sprintf("/fake/bin%d/ssh", i)
		m[p] = fc
		paths = append(paths, p)
	}
	home := fakeHome(t, m)
	if config != "" {
		writeFile(t, filepath.Join(home, ".ssh", "config"), config)
	}
	out := &strings.Builder{}
	fx := Fixer{Clients: paths, Out: out}
	if code := fx.Show(context.Background()); code != FixExitOK {
		t.Fatalf("fix exit %d\n%s", code, out)
	}
	plans, err := fx.Plan(context.Background())
	if err != nil || len(plans) != 1 || plans[0].State != FixPlanned {
		t.Fatalf("plans %+v, %v\n%s", plans, err, out)
	}
	return plans[0].Hybrids, out.String()
}

const (
	mlkem   = "mlkem768x25519-sha256"
	sntrupO = "sntrup761x25519-sha512@openssh.com"
	mlkemP  = "mlkem768nistp256-sha256"
	mlkem1k = "mlkem1024nistp384-sha384"
)

// (a) `ssh -Q kex` lists sntrup before mlkem, and the user config puts it
// before mlkem too; the client's built-in default (ssh -F none -G) puts
// mlkem first, and that order is the one written.
func TestFixOrderFollowsBuiltinDefault(t *testing.T) {
	fc := &fakeClient{
		list:  []string{"curve25519-sha256", sntrup, mlkem, "ecdh-sha2-nistp256"},
		deflt: []string{mlkem, "curve25519-sha256", sntrup},
	}
	got, out := orderCase(t, "Host *\n    KexAlgorithms curve25519-sha256,"+sntrup+","+mlkem+"\n", fc)
	if want := []string{mlkem, sntrup}; !slices.Equal(got, want) {
		t.Fatalf("hybrids %v, want %v\n%s", got, want, out)
	}
	if !strings.Contains(out, "KexAlgorithms "+mlkem+","+sntrup+",curve25519-sha256\n") || !strings.Contains(out, "hybrid order: as in the built-in default of /fake/bin0/ssh") {
		t.Fatalf("plan:\n%s", out)
	}
}

// (b) Hybrids the client lists but its built-in default does not follow
// it in kexTable's order, not in `ssh -Q kex` order.
func TestFixOrderRestFromTable(t *testing.T) {
	fc := &fakeClient{
		list:  []string{"curve25519-sha256", mlkem1k, sntrup, mlkemP, mlkem},
		deflt: []string{"curve25519-sha256", sntrup},
	}
	got, out := orderCase(t, "", fc)
	if want := []string{sntrup, mlkem, mlkemP, mlkem1k}; !slices.Equal(got, want) {
		t.Fatalf("hybrids %v, want %v\n%s", got, want, out)
	}
}

// (c) Without a usable ssh -F none -G the order is kexTable's alone, and
// the plan says so in one line.
func TestFixOrderTableWhenNoBuiltin(t *testing.T) {
	for _, mode := range []string{"fail", "noline"} {
		t.Run(mode, func(t *testing.T) {
			fc := &fakeClient{
				list:  []string{"curve25519-sha256", sntrupO, mlkem},
				deflt: []string{"curve25519-sha256", sntrupO, mlkem},
				fnone: mode,
			}
			got, out := orderCase(t, "", fc)
			if want := []string{mlkem, sntrupO}; !slices.Equal(got, want) {
				t.Fatalf("hybrids %v, want %v\n%s", got, want, out)
			}
			if !strings.Contains(out, "hybrid order: pqcheck's table order (/fake/bin0/ssh: ssh -F none -G") {
				t.Fatalf("plan:\n%s", out)
			}
		})
	}
}

// (d) Two clients read one file. The candidates are the hybrids both list;
// the order is the built-in default of the first unprotected one (here the
// second: the first is capable by its own default).
func TestFixOrderSharedFile(t *testing.T) {
	a := &fakeClient{
		list:  []string{"curve25519-sha256", mlkem, sntrup, mlkemP},
		deflt: []string{mlkem, mlkemP, sntrup, "curve25519-sha256"},
	}
	b := &fakeClient{
		list:  []string{"curve25519-sha256", mlkem, sntrup},
		deflt: []string{"curve25519-sha256", sntrup, mlkem},
	}
	got, out := orderCase(t, "Host pqcheck-named.example\n    User x\n", a, b)
	if want := []string{sntrup, mlkem}; !slices.Equal(got, want) {
		t.Fatalf("hybrids %v, want %v\n%s", got, want, out)
	}
	if !strings.Contains(out, "built-in default of /fake/bin1/ssh") {
		t.Fatalf("plan:\n%s", out)
	}
}

func TestUnifiedDiff(t *testing.T) {
	got := unifiedDiff("h/.ssh/config", []byte("a\nb\nc\nd\ne\nf\n"), true, []byte("a\nb\nc\nd\nX\ne\nf\n"))
	want := "--- a/h/.ssh/config\n+++ b/h/.ssh/config\n@@ -2,5 +2,6 @@\n b\n c\n d\n+X\n e\n f\n"
	if got != want {
		t.Errorf("insert:\n%s\nwant\n%s", got, want)
	}
	got = unifiedDiff("c", []byte("x"), true, []byte("x\ny\n"))
	want = "--- a/c\n+++ b/c\n@@ -1 +1,2 @@\n-x\n\\ No newline at end of file\n+x\n+y\n"
	if got != want {
		t.Errorf("no newline:\n%s\nwant\n%s", got, want)
	}
	got = unifiedDiff("c", nil, false, []byte("Host *\n"))
	if want = "--- /dev/null\n+++ b/c\n@@ -0,0 +1 @@\n+Host *\n"; got != want {
		t.Errorf("new file:\n%s\nwant\n%s", got, want)
	}
}

// FAKE ssh: the fake client must refuse unknown names, or the shared-file
// tests prove nothing.
func TestFakeClientRefusesUnknownName(t *testing.T) {
	fc := &fakeClient{list: noHybrid, deflt: noHybrid}
	f := writeFile(t, filepath.Join(t.TempDir(), "c"), "Host nomatch\n    KexAlgorithms mlkem768x25519-sha256\n")
	if _, err := fc.resolve([]string{f}, "x"); err == nil {
		t.Fatal("fake accepted an unknown name in a block that does not apply")
	}
}
