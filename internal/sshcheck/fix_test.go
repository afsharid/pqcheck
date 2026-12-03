package sshcheck

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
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
	list  []string // ssh -Q kex
	deflt []string // order without any config
}

func (fc *fakeClient) userConfig() string { return filepath.Join(fc.home, ".ssh", "config") }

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
		return "userknownhostsfile " + filepath.ToSlash(fc.home) + "/.ssh/known_hosts\n", fakeRelease, nil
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
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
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

// roundtrip runs audit unprotected -> fix --apply -> audit protected ->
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
	cfg := filepath.Join(home, ".ssh", "config")
	if fx.ConfigFile != "" {
		cfg = fx.ConfigFile
	}
	written, _ := os.ReadFile(cfg)
	if s := status(t, fx); s != finding.Protected {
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
	baks, _ := filepath.Glob(filepath.Join(home2, ".ssh", backupDir, "*.bak"))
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
			"Host * !foo\n    KexAlgorithms curve25519-sha256\n",
			"Host * !foo\n    KexAlgorithms " + h + ",curve25519-sha256\n"},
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

// FAKE ssh. A named block with settings of its own keeps them.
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
	// Make it classical again by hand, then apply a second time.
	second := strings.Replace(string(first), "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,", "KexAlgorithms ", 1)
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
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need a privilege on Windows")
	}
	home, fx, out := oneFake(t)
	real := writeFile(t, filepath.Join(t.TempDir(), "dotfiles", "ssh_config"), "KexAlgorithms curve25519-sha256\n")
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	if err := os.Symlink(real, filepath.Join(home, ".ssh", "config")); err != nil {
		t.Fatal(err)
	}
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
	if err := os.Symlink(dir, filepath.Join(home2, ".ssh")); err != nil {
		t.Fatal(err)
	}
	if code := fx2.Apply(context.Background()); code != FixExitNotDone || !strings.Contains(out2.String(), "symlink") {
		t.Fatalf(".ssh symlink: exit %d\n%s", code, out2)
	}
}

// FAKE ssh. Forms pqcheck does not edit: no write, the manual line shown.
func TestFixFakeRefusedForms(t *testing.T) {
	for _, body := range []string{
		"KexAlgorithms +curve25519-sha256\n",
		"KexAlgorithms -ecdh-sha2-nistp256\n",
		"\"KexAlgorithms\" curve25519-sha256\n",
	} {
		home, fx, out := oneFake(t)
		writeCfg(t, home, body)
		before := tree(t, home)
		code := fx.Apply(context.Background())
		if tree(t, home) != before {
			t.Fatalf("%q written", body)
		}
		if code != FixExitNotDone || !strings.Contains(out.String(), "no automatic change") || !strings.Contains(out.String(), "KexAlgorithms ^mlkem768x25519-sha256") {
			t.Errorf("%q: exit %d\n%s", body, code, out)
		}
	}
}

// FAKE ssh. Already protected: nothing to do, exit 0, nothing written.
func TestFixFakeNothingToDo(t *testing.T) {
	home, fx, out := oneFake(t)
	writeCfg(t, home, "KexAlgorithms mlkem768x25519-sha256\n")
	before := tree(t, home)
	if code := fx.Apply(context.Background()); code != FixExitOK || tree(t, home) != before || !strings.Contains(out.String(), "no change") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

// FAKE ssh. The target is outside the home the client and the account use.
func TestFixFakeForeignHome(t *testing.T) {
	_, fx, out := oneFake(t)
	other := t.TempDir()
	lookupAccountHome = func() (string, error) { return other, nil }
	if code := fx.Apply(context.Background()); code == FixExitOK {
		t.Fatalf("exit %d\n%s", code, out)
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
