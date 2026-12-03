package sshcheck

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

type prescanEnv struct {
	t     *testing.T
	dir   string
	count int
}

// newPrescanEnv makes a temporary home. Paths are absolute under it; HOME
// and USERPROFILE point there, so a relative Include never reads the real
// ~/.ssh.
func newPrescanEnv(t *testing.T) *prescanEnv {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	return &prescanEnv{t: t, dir: dir}
}

func (e *prescanEnv) write(rel, body string) string {
	e.t.Helper()
	p := filepath.Join(e.dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		e.t.Fatal(err)
	}
	return filepath.ToSlash(p)
}

func (e *prescanEnv) cfg(line string) string {
	e.count++
	return e.write(fmt.Sprintf("cfg/c%03d", e.count), line+"\n")
}

// TestPrescanTable runs prescan on one config per line, without any ssh.
// Every refusal names the error it must be: errMatchExec means the file
// holding Match exec was resolved and read; errInclude means the line was
// refused as unreadable.
func TestPrescanTable(t *testing.T) {
	e := newPrescanEnv(t)
	evil := e.write("inc", "Match exec \"x\"\n")
	e.write("d/a", "Match exec \"x\"\n")
	evilDir := filepath.ToSlash(filepath.Join(e.dir, "d"))
	harmless := e.write("harmless", "Host x\n  User y\n")
	// A '~' inside a path is an ordinary character (glob.c globtilde), as in
	// the Windows runner's C:\Users\RUNNER~1.
	tildeEvil := e.write("a~1/inc", "Match exec \"x\"\n")
	tildeHarmless := e.write("b~1/inc", "Host x\n")
	e.write(".ssh/conf.d/one", "Host a\n  Port 2222\n")
	e.write(".ssh/conf.d/two", "Match final all\n")
	e.write(".ssh/evil.d/x", "Match exec \"x\"\n")
	e.write("home-evil", "Match exec \"x\"\n")

	refuse := map[string]struct {
		line string
		want error
	}{
		"CR after Match":        {"Match\rexec \"x\"", errMatchExec},
		"leading =":             {"=Match exec \"x\"", errMatchExec},
		"leading empty quote":   {"\"\" Match exec \"x\"", errMatchExec},
		"CR after Include":      {"Include\r" + evil, errInclude},
		"leading = Include":     {"=Include " + evil, errInclude},
		"empty quote Include":   {"\"\" Include " + evil, errInclude},
		"bracket glob":          {"Include " + evilDir + "/[!x]*", errInclude},
		"plain":                 {"Match exec \"x\"", errMatchExec},
		"negated":               {"match host a !exec \"x\"", errMatchExec},
		"match equals":          {"Match=exec x", errMatchExec},
		"exec equals":           {"Match exec=\"x\"", errMatchExec},
		"single quotes":         {"Match 'exec' 'x'", errMatchExec},
		"quoted keyword":        {"\"Match\" exec \"x\"", errMatchExec},
		"backslash in exec":     {"Match e\\xec x", errMatchExec},
		"include plain":         {"Include " + evil, errMatchExec},
		"include dquote":        {"Include \"" + evil + "\"", errMatchExec},
		"include squote":        {"Include '" + evil + "'", errMatchExec},
		"include equals":        {"Include=" + evil, errMatchExec},
		"include star":          {"Include " + evilDir + "/*", errMatchExec},
		"include token":         {"Include ~/.ssh/%h.conf", errInclude},
		"include env":           {"Include ${HOME}/x", errInclude},
		"include ~user":         {"Include ~root/x", errInclude},
		"include unclosed":      {"Include \"" + evil, errInclude},
		"include esc quote":     {"Include \\\"" + evil + "\\\"", errInclude},
		"quote inside keyword":  {"Mat\"ch\" exec \"x\"", errMatchExec},
		"quote inside exec":     {"Match e\"x\"ec \"x\"", errMatchExec},
		"upper case":            {"MATCH EXEC \"x\"", errMatchExec},
		"spaced =":              {"Match = exec \"x\"", errMatchExec},
		"quote inside Include":  {"Inc\"lude\" " + evil, errInclude},
		"invalid UTF-8 Include": {"Include " + harmless + "\xff", errInclude},
		"empty quoted argument": {"Include \"\" " + evil, errInclude},
		"false alarm host":      {"Match host executor.example", errMatchExec},
		"relative Include evil": {"Include evil.d/*", errMatchExec},
		"home Include evil":     {"Include ~/home-evil", errMatchExec},
		"tilde in path":         {"Include " + tildeEvil, errMatchExec},
		"quoted tilde in path":  {"Include \"" + tildeEvil + "\"", errMatchExec},
		"tilde in glob":         {"Include " + filepath.ToSlash(filepath.Join(e.dir, "a~*")) + "/inc", errMatchExec},
		"programdata":           {"Include __PROGRAMDATA__/ssh/x", errInclude},
		"programdata lower":     {"Include __programdata__/ssh/x", errInclude},
	}
	if runtime.GOOS == "windows" {
		refuse["upper-case glob"] = struct {
			line string
			want error
		}{"Include " + evilDir + "/A*", errMatchExec}
		refuse["driveless rooted"] = struct {
			line string
			want error
		}{"Include " + evil[2:], errInclude}
	} else {
		refuse["backslash Include"] = struct {
			line string
			want error
		}{"Include " + evilDir + "/\\a", errInclude}
	}
	allow := map[string]string{
		"Match final all":       "Match final all",
		"Match host":            "Match host x",
		"Host matchbox":         "Host matchbox",
		"comment":               "# Match exec \"x\"",
		"indented comment":      "   # Match exec \"x\"",
		"include in a value":    "IdentityFile ~/.ssh/include_key",
		"exec in ProxyCommand":  "ProxyCommand exec nc %h %p",
		"relative Include":      "Include conf.d/*",
		"Include=":              "Include=" + harmless,
		"Include = and comment": "Include = " + harmless + " #" + evil,
		"quoted harmless":       "Include '" + harmless + "' \"" + harmless + "\"",
		"tilde path harmless":   "Include " + tildeHarmless,
	}

	for name, c := range refuse {
		if err := prescan("/fake/ssh", e.cfg(c.line)); !errors.Is(err, c.want) {
			t.Errorf("refuse %s: prescan(%q) = %v, want %v", name, c.line, err, c.want)
		}
	}
	for name, line := range allow {
		if err := prescan("/fake/ssh", e.cfg(line)); err != nil {
			t.Errorf("allow %s: prescan(%q) = %v", name, line, err)
		}
	}
	t.Logf("%d refused, %d allowed", len(refuse), len(allow))
}

// The Windows and POSIX path rules are pure functions; both run everywhere.
func TestIncludeArgProblem(t *testing.T) {
	cases := []struct {
		goos, arg string
		ok        bool
	}{
		{"windows", `C:\Users\RUNNER~1\inc`, true},
		{"windows", `c:/x/y`, true},
		{"windows", `~\.ssh\x`, true},
		{"windows", `~/.ssh/x`, true},
		{"windows", `conf.d\*`, true},
		{"windows", `/Users/x/inc`, false},
		{"windows", `\x\inc`, false},
		{"windows", `\\server\share\x`, false},
		{"windows", `\\?\C:\x`, false},
		{"windows", `C:foo`, false},
		{"windows", `1:/x`, false},
		{"windows", `a:b`, false},
		{"windows", `~x`, false},
		{"linux", `/a/RUNNER~1/inc`, true},
		{"linux", `/a/d~/a~*`, true},
		{"linux", `~/x`, true},
		{"linux", `~`, false},
		{"linux", `~root/x`, false},
		{"linux", `~\x`, false},
		{"linux", `C:/x`, true}, // relative on POSIX; joined to the base dir as ssh does
	}
	for _, c := range cases {
		if got := includeArgProblem(c.arg, c.goos) == ""; got != c.ok {
			t.Errorf("includeArgProblem(%q, %s) ok=%v, want %v", c.arg, c.goos, got, c.ok)
		}
	}
	// Whole lines through plainInclude with the Windows rules.
	for line, ok := range map[string]bool{
		`Include C:\x\inc`:         true,
		`Include \\server\share\x`: false,
		`Include C:\x\ y`:          false,
		`Include /Users/x`:         false,
	} {
		if _, err := plainInclude(line, "windows"); (err == nil) != ok {
			t.Errorf("plainInclude(%q, windows) = %v, want ok=%v", line, err, ok)
		}
	}
}

func TestFoldCase(t *testing.T) {
	for in, want := range map[string]string{
		`C:/x/A*.CONF`:           `C:/x/[aA]*.[cC][oO][nN][fF]`,
		`c:\d\a?`:                `c:\d\[aA]?`,
		`/t/é*`:                  `/t/é*`,
		`C:/x/a.conf`:            `C:/x/a.conf`,
		`rel/1*`:                 `rel/1*`,
		`C:/Users/RUNNER~1/D*/x`: `C:/Users/RUNNER~1/[dD]*/x`,
	} {
		if got := foldCase(in); got != want {
			t.Errorf("foldCase(%q) = %q, want %q", in, got, want)
		}
	}
	// The classes it makes are real: on any system they match both cases.
	e := newPrescanEnv(t)
	e.write("fc/a.conf", "x")
	m, err := filepath.Glob(foldCase(filepath.Join(e.dir, "fc") + "/A*.CONF"))
	if err != nil || len(m) != 1 {
		t.Fatalf("Glob(foldCase) = %v, %v", m, err)
	}
}

// audit's probe rule: a Host or Match pattern other than "*" that names a
// probe makes the default unobservable.
func TestPrescanProbes(t *testing.T) {
	e := newPrescanEnv(t)
	probes := []string{placeholderA, placeholderB}
	incP := e.write("inc-p", "Host p*\n  KexAlgorithms mlkem768x25519-sha256\n")
	tail := "\n    KexAlgorithms mlkem768x25519-sha256\nHost *\n    KexAlgorithms curve25519-sha256\n"
	refuse := []string{
		"Host pqcheck.invalid pqcheckdefaultprobe",
		"Host p*",
		"Match host=pq*",
		"Match host \"pq*,x\"",
		"Ho\"st\"pqcheck.invalid",
		"Host *.invalid",
		"Match originalhost pqcheck*",
		"Host !pqcheck.invalid *",
		"\"Host\" PQCHECK.INVALID",
		"=Host pq?heck.invalid",
		"Include " + incP,
	}
	allow := []string{
		"Host *",
		"Host * !bastion",
		"Host github.com gitlab.com",
		"Host *.example.com",
		"Match all",
		"Match final all",
		"Match host *.example.com",
		"HostName example.com",
		"HostKeyAlgorithms ssh-ed25519",
		"# Host p*",
	}
	for _, l := range refuse {
		if err := prescanProbes("/fake/ssh", e.cfg(l+tail), probes); !errors.Is(err, errProbeMatch) {
			t.Errorf("refuse %q: %v", l, err)
		}
	}
	for _, l := range allow {
		if err := prescanProbes("/fake/ssh", e.cfg(l+tail), probes); err != nil {
			t.Errorf("allow %q: %v", l, err)
		}
		// verify does not apply the rule.
	}
	if err := prescan("/fake/ssh", e.cfg("Host p*"+tail)); err != nil {
		t.Errorf("without probes: %v", err)
	}
	t.Logf("%d refused, %d allowed", len(refuse), len(allow))
}

func TestWildMatch(t *testing.T) {
	for _, c := range []struct {
		p, s string
		ok   bool
	}{
		{"*", "x", true}, {"p*", "pqcheck.invalid", true}, {"pq?heck.invalid", "pqcheck.invalid", true},
		{"*.invalid", "pqcheckdefaultprobe", false}, {"x", "xy", false}, {"*x*", "abxcd", true}, {"", "", true},
	} {
		if wildMatch(c.p, c.s) != c.ok {
			t.Errorf("wildMatch(%q, %q) != %v", c.p, c.s, c.ok)
		}
	}
}

// audit's Match criterion rule: only criteria that answer the same for every
// invocation with one host name (all, final, host, originalhost, localuser,
// version) leave the default observable.
func TestPrescanMatchCriteria(t *testing.T) {
	e := newPrescanEnv(t)
	probes := []string{placeholderA, placeholderB}
	incUser := e.write("inc-user", "Match user git\n  KexAlgorithms curve25519-sha256\n")
	refuse := []string{
		"Match canonical",
		"Match !canonical",
		"Match final canonical",
		"Match \"canonical\"",
		"Match user git",
		"Match host *.example.com user git",
		"Match localnetwork 10.0.0.0/8",
		"Match tagged work",
		"Match command git*",
		"Match sessiontype shell",
		"Match futurecriterion x",
		"Match host \"a b\" all",
		"=Match canonical",
		"Include " + incUser,
	}
	allow := []string{
		"Match all",
		"Match final all",
		"Match final",
		"Match host *.example.com",
		"Match host=*.example.com",
		"Match !host *.example.com",
		"Match originalhost a,b",
		"Match localuser alice",
		"Match version OpenSSH_10*",
		"Match all # user git",
		"# Match canonical",
		"Host canonical",
		"HostName user.example.com",
	}
	body := "\n  KexAlgorithms curve25519-sha256\n"
	for _, l := range refuse {
		if err := prescanProbes("/fake/ssh", e.cfg(l+body), probes); !errors.Is(err, errMatchCriterion) {
			t.Errorf("refuse %q: %v, want errMatchCriterion", l, err)
		}
	}
	for _, l := range allow {
		if err := prescanProbes("/fake/ssh", e.cfg(l+body), probes); err != nil {
			t.Errorf("allow %q: %v", l, err)
		}
	}
	// verify passes no probe names and does not apply the rule.
	if err := prescan("/fake/ssh", e.cfg("Match canonical"+body)); err != nil {
		t.Errorf("verify path: %v", err)
	}
	t.Logf("%d refused, %d allowed", len(refuse), len(allow))
}
