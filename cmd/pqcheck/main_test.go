package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
)

func stubAudit(t *testing.T, fs ...finding.Finding) {
	t.Helper()
	old := auditChecks
	auditChecks = func(context.Context) []finding.Finding { return fs }
	t.Cleanup(func() { auditChecks = old })
}

func runArgs(args ...string) (code int, stdout, stderr string) {
	var o, e bytes.Buffer
	code = run(args, &o, &e)
	return code, o.String(), e.String()
}

// The exit codes in the usage text are the contract; this table pins them.
func TestUsageStatesExitCodes(t *testing.T) {
	want := "Exit codes of audit and verify: 0 no item unprotected and no counted item\nunknown, 1 some item unprotected (1 outranks 4), 4 no item unprotected but\nsome counted item unknown, or no item at all, 2 usage error or output that\ncould not be written."
	if !strings.Contains(usage, want) {
		t.Fatalf("usage text no longer states %q", want)
	}
	// browser.none is never absent (browsercheck), so the help must not
	// list a missing browser among the absent items.
	if strings.Contains(usage, "no browser") {
		t.Error(`usage lists "no browser" as absent; the browser check never marks absent`)
	}
	if !strings.Contains(usage, "The disk checks,\nthe browser check and verify never mark an item absent.") {
		t.Error("usage no longer says which checks never mark an item absent")
	}
}

func TestAuditExitCodes(t *testing.T) {
	p := finding.Finding{ID: "p", Status: finding.Protected, Evidence: "e"}
	c := finding.Finding{ID: "c", Status: finding.Capable, Evidence: "e"}
	u := finding.Finding{ID: "u", Status: finding.Unprotected, Evidence: "e"}
	k := finding.Finding{ID: "k", Status: finding.Unknown}
	a := finding.Finding{ID: "a", Status: finding.Unknown, Absent: true}
	cases := []struct {
		name string
		in   []finding.Finding
		want int
	}{
		{"all protected", []finding.Finding{p}, 0},
		{"capable", []finding.Finding{p, c}, 0},
		{"absent only", []finding.Finding{a}, 0},
		{"unprotected", []finding.Finding{p, u}, 1},
		{"unprotected and unknown", []finding.Finding{k, u, a}, 1},
		{"unknown", []finding.Finding{p, k}, 4},
		{"none", nil, 4},
	}
	for _, c := range cases {
		for _, args := range [][]string{{"audit"}, {"audit", "--json"}, {"audit", "-json"}} {
			stubAudit(t, c.in...)
			if code, _, errOut := runArgs(args...); code != c.want {
				t.Errorf("%s %v: exit %d, want %d (stderr %q)", c.name, args, code, c.want, errOut)
			}
		}
	}
}

func TestUsageErrors(t *testing.T) {
	stubAudit(t, finding.Finding{Status: finding.Protected, Evidence: "e"})
	oldTLS := verifyTLS
	t.Cleanup(func() { verifyTLS = oldTLS })
	verifyTLS = func(_ context.Context, target string, _ io.Writer) finding.Finding {
		t.Errorf("usage error connected to %q", target)
		return finding.Finding{}
	}
	for _, args := range [][]string{
		{},
		{"nosuch"},
		{"audit", "--nosuch"},
		{"audit", "extra"},
		{"audit", "--json=maybe"},
		{"verify"},
		{"verify", "nosuch"},
		{"verify", "ssh"},
		{"verify", "ssh", "a", "b"},
		{"verify", "ssh", "--nosuch", "a"},
		{"verify", "ssh", "-oProxyCommand=x"},
		{"verify", "tls"},
		{"verify", "tls", "a", "b"},
		{"verify", "tls", "--nosuch", "a"},
		{"verify", "tls", "-x"},
		{"verify", "tls", "--", "-x"},
		{"verify", "tls", "https://example.com"},
		{"verify", "tls", "example.com/path"},
		{"verify", "tls", "exa mple.com"},
		{"verify", "tls", "example.com\n"},
		{"verify", "tls", "example.com:0"},
		{"verify", "tls", "user@example.com"},
		{"verify", "tls", "example.com?x"},
		{"verify", "tls", "example.com#x"},
		{"verify", "tls", `example.com\x`},
		{"verify", "tls", "bücher.example"},
	} {
		if code, _, _ := runArgs(args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

func TestHelpExitsZero(t *testing.T) {
	for _, args := range [][]string{
		{"help"}, {"--help"}, {"-h"},
		{"audit", "--help"}, {"audit", "-h"}, {"verify", "--help"}, {"verify", "ssh", "--help"},
		{"verify", "ssh", "github.com", "-h"}, {"fix", "--help"},
		{"verify", "tls", "--help"}, {"verify", "tls", "example.com", "-h"},
	} {
		code, out, _ := runArgs(args...)
		if code != 0 || !strings.Contains(out, "Exit codes of audit and verify:") {
			t.Errorf("%v: exit %d, output %q", args, code, out)
		}
	}
}

func TestAuditJSONIsValid(t *testing.T) {
	stubAudit(t, finding.Finding{ID: "x", Title: "X", Status: finding.Unknown})
	code, out, _ := runArgs("audit", "--json")
	var got []finding.Finding
	if err := json.Unmarshal([]byte(out), &got); err != nil || len(got) != 1 || got[0].ID != "x" {
		t.Fatalf("exit %d, output %q, err %v", code, out, err)
	}
}

func TestVerifySSHArgs(t *testing.T) {
	old := verifySSH
	t.Cleanup(func() { verifySSH = old })
	var gotHost string
	verifySSH = func(_ context.Context, host, _ string, _ io.Writer) finding.Finding {
		gotHost = host
		return finding.Finding{ID: "ssh.verify", Status: finding.Unprotected, Evidence: "negotiated ecdh-sha2-nistp256"}
	}
	for _, args := range [][]string{{"verify", "ssh", "github.com"}, {"verify", "ssh", "--json", "github.com"}, {"verify", "ssh", "github.com", "--json"}} {
		gotHost = ""
		if code, _, errOut := runArgs(args...); code != 1 || gotHost != "github.com" {
			t.Errorf("%v: exit %d host %q stderr %q", args, code, gotHost, errOut)
		}
	}
}

// Every verify ssh finding names how the host identity was treated, as an
// `identity:` line in text output and a `host_identity` field in JSON.
func TestVerifySSHStatesHostIdentity(t *testing.T) {
	old := verifySSH
	t.Cleanup(func() { verifySSH = old })
	verifySSH = func(_ context.Context, _, _ string, _ io.Writer) finding.Finding {
		return finding.Finding{ID: "ssh.verify", Status: finding.Unknown, HostIdentity: "not checked; pqcheck reads no known_hosts file and checks no host key authenticity"}
	}
	code, out, _ := runArgs("verify", "ssh", "github.com")
	if code != 4 || !strings.Contains(out, "  identity: ") {
		t.Errorf("text output: exit %d, %q", code, out)
	}
	code, out, _ = runArgs("verify", "ssh", "--json", "github.com")
	if code != 4 || !strings.Contains(out, `"host_identity"`) {
		t.Errorf("JSON output: exit %d, %q", code, out)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestOutputWriteErrorExitsTwo(t *testing.T) {
	stubAudit(t, finding.Finding{Status: finding.Protected, Evidence: "e"})
	if code := run([]string{"audit"}, failWriter{}, io.Discard); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
}

func TestVerifyTLSArgs(t *testing.T) {
	old := verifyTLS
	t.Cleanup(func() { verifyTLS = old })
	var got string
	verifyTLS = func(_ context.Context, target string, _ io.Writer) finding.Finding {
		got = target
		return finding.Finding{ID: "tls.verify", Status: finding.Protected, Evidence: "negotiated X25519MLKEM768 (0x11EC), TLS 1.3"}
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"verify", "tls", "example.com"}, "example.com"},
		{[]string{"verify", "tls", "--json", "example.com:8443"}, "example.com:8443"},
		{[]string{"verify", "tls", "[::1]:443", "--json"}, "[::1]:443"},
		{[]string{"verify", "tls", "::1"}, "::1"},
		{[]string{"verify", "tls", "GITHUB.COM"}, "GITHUB.COM"},
		{[]string{"verify", "tls", "--", "github.com"}, "github.com"},
		{[]string{"verify", "tls", "github.com."}, "github.com."},
	} {
		got = ""
		if code, _, errOut := runArgs(c.args...); code != 0 || got != c.want {
			t.Errorf("%v: exit %d target %q stderr %q", c.args, code, got, errOut)
		}
	}
	code, out, _ := runArgs("verify", "tls", "--json", "example.com")
	var fs []finding.Finding
	if err := json.Unmarshal([]byte(out), &fs); err != nil || code != 0 || len(fs) != 1 || fs[0].Status != finding.Protected {
		t.Fatalf("exit %d output %q err %v", code, out, err)
	}
}

type stubFixer struct {
	t    *testing.T
	code int
	ran  *string
	out  io.Writer
}

func (s stubFixer) Show(context.Context) int {
	*s.ran = "show"
	io.WriteString(s.out, "x\n")
	return s.code
}
func (s stubFixer) Apply(context.Context) int {
	*s.ran = "apply"
	io.WriteString(s.out, "x\n")
	return s.code
}
func (s stubFixer) Undo(context.Context) int {
	*s.ran = "undo"
	io.WriteString(s.out, "x\n")
	return s.code
}

func stubFix(t *testing.T, code int) (*string, *string) {
	t.Helper()
	ran, gotSSH := new(string), new(string)
	old := newFixer
	newFixer = func(sshPath string, out io.Writer) fixer {
		*gotSSH = sshPath
		return stubFixer{t: t, code: code, ran: ran, out: out}
	}
	t.Cleanup(func() { newFixer = old })
	return ran, gotSSH
}

// The fix exit codes in --help are the contract; this pins them and the
// flags that pick the mode.
func TestFixArgsAndExitCodes(t *testing.T) {
	// Compared with white space collapsed: the text may wrap anywhere.
	flat := strings.Join(strings.Fields(usage), " ")
	for _, want := range []string{"fix exit codes: 0 done or nothing to change, 1 some config not changed,", "2 usage error or output that could not be written, 3 a file operation failed part way"} {
		if !strings.Contains(flat, want) {
			t.Fatalf("usage no longer states %q", want)
		}
	}
	for _, c := range []struct {
		args []string
		mode string
	}{
		{[]string{"fix"}, "show"}, {[]string{"fix", "--apply"}, "apply"}, {[]string{"fix", "--undo"}, "undo"},
		{[]string{"fix", "--apply", "--ssh", "/x/ssh"}, "apply"},
	} {
		for _, code := range []int{0, 1, 3} {
			ran, ssh := stubFix(t, code)
			if got, _, _ := runArgs(c.args...); got != code || *ran != c.mode {
				t.Errorf("%v: exit %d mode %q, want %d %q", c.args, got, *ran, code, c.mode)
			}
			if strings.Contains(strings.Join(c.args, " "), "/x/ssh") && *ssh != "/x/ssh" {
				t.Errorf("--ssh not passed: %q", *ssh)
			}
		}
	}
	for _, args := range [][]string{{"fix", "--apply", "--undo"}, {"fix", "extra"}, {"fix", "--nosuch"}} {
		ran, _ := stubFix(t, 0)
		if got, _, _ := runArgs(args...); got != 2 || *ran != "" {
			t.Errorf("%v: exit %d ran %q, want 2 and nothing run", args, got, *ran)
		}
	}
	if !strings.Contains(usage, "Output that could not be written turns 0 into 2; 1 and 3 stay.") {
		t.Fatal("usage no longer states the exit code precedence")
	}
	// The environment home rule, worded as in README ("What it writes, and
	// where").
	for _, want := range []string{
		"fix: the environment home is HOME, or on Windows USERPROFILE when HOME is\nempty; when it is not the home ssh reports, fix shows, writes and restores\nnothing and exits 1.",
		"in your account's\nhome only when no client reports one",
	} {
		if !strings.Contains(usage, want) {
			t.Fatalf("usage no longer states %q", want)
		}
	}
	// Unwritable output: 0 becomes 2, while 1 and 3 say more and stay.
	for _, c := range []struct{ base, want int }{{0, 2}, {1, 1}, {3, 3}} {
		for _, args := range [][]string{{"fix"}, {"fix", "--apply"}, {"fix", "--undo"}} {
			ran, _ := stubFix(t, c.base)
			if code := run(args, failWriter{}, io.Discard); code != c.want || *ran == "" {
				t.Errorf("%v, unwritable output, fix returned %d: exit %d, want %d", args, c.base, code, c.want)
			}
		}
	}
}

// Item 11 of review 1: --help and README give the same undo command after
// --apply --ssh, and the same way out when the clients report several
// homes.
func TestUndoSSHDocumented(t *testing.T) {
	readme, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	norm := func(s string) string { return strings.Join(strings.Fields(strings.ReplaceAll(s, "`", "")), " ") }
	for _, want := range []string{
		"After fix --apply --ssh <path>, undo with pqcheck fix --undo --ssh <path>.",
		"When the clients report more than one home, fix, --apply and --undo refuse; run them with --ssh <path> for one client, with HOME set to its home.",
	} {
		if !strings.Contains(norm(usage), want) {
			t.Errorf("--help lacks %q", want)
		}
		if !strings.Contains(norm(string(readme)), want) {
			t.Errorf("README lacks %q", want)
		}
	}
}

// Item 10 of review 1: "help" asks for help only as the command or right
// after it. Elsewhere it is an argument: verify ssh and verify tls take it
// as the host name. Flags -h, -help and --help ask for help anywhere before
// "--". The stubs connect nowhere.
func TestHelpWordOnlyAfterCommand(t *testing.T) {
	oldSSH, oldTLS := verifySSH, verifyTLS
	t.Cleanup(func() { verifySSH, verifyTLS = oldSSH, oldTLS })
	var host string
	verifySSH = func(_ context.Context, h, _ string, _ io.Writer) finding.Finding {
		host = "ssh " + h
		return finding.Finding{ID: "ssh.verify", Status: finding.Unknown}
	}
	verifyTLS = func(_ context.Context, h string, _ io.Writer) finding.Finding {
		host = "tls " + h
		return finding.Finding{ID: "tls.verify", Status: finding.Unknown}
	}
	ran, _ := stubFix(t, 0)
	stubAudit(t, finding.Finding{Status: finding.Protected, Evidence: "e"})

	for _, c := range []struct {
		args []string
		host string
	}{
		{[]string{"verify", "ssh", "help"}, "ssh help"},
		{[]string{"verify", "ssh", "--json", "help"}, "ssh help"},
		{[]string{"verify", "tls", "help"}, "tls help"},
		{[]string{"verify", "tls", "help", "--json"}, "tls help"},
	} {
		host = ""
		code, out, errOut := runArgs(c.args...)
		if host != c.host || code != 4 || strings.Contains(out, "Exit codes of audit and verify:") {
			t.Errorf("%v: verified %q (want %q), exit %d (want 4), help printed %v, stderr %q", c.args, host, c.host, code, strings.Contains(out, "Exit codes"), errOut)
		}
	}

	for _, args := range [][]string{
		{"help"}, {"audit", "help"}, {"verify", "help"}, {"fix", "help"}, {"version", "help"},
		{"verify", "ssh", "-help"}, {"verify", "ssh", "host", "--help"}, {"verify", "tls", "-h", "host"},
		{"fix", "--apply", "-h"}, {"audit", "--json", "--help"},
	} {
		host, *ran = "", ""
		code, out, _ := runArgs(args...)
		if code != 0 || !strings.Contains(out, "Exit codes of audit and verify:") || host != "" || *ran != "" {
			t.Errorf("%v: exit %d, verified %q, fix ran %q; want the help", args, code, host, *ran)
		}
	}

	for _, args := range [][]string{
		{"audit", "--json", "help"}, {"fix", "--apply", "help"}, {"fix", "--undo", "help"}, {"version", "--json", "help"},
	} {
		host, *ran = "", ""
		code, out, _ := runArgs(args...)
		if code != 2 || strings.Contains(out, "Exit codes of audit and verify:") || *ran != "" {
			t.Errorf("%v: exit %d, fix ran %q, help printed %v; want a usage error (2)", args, code, *ran, strings.Contains(out, "Exit codes"))
		}
	}
}

// The help rule of item 10 is stated in --help and README.
func TestHelpWordDocumented(t *testing.T) {
	readme, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	flat := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	if want := "help is an argument: pqcheck verify ssh help contacts a host named help."; !strings.Contains(flat(usage), want) {
		t.Errorf("--help lacks %q", want)
	}
	if want := "`pqcheck verify ssh help` and `pqcheck verify tls help` contact a host named `help`."; !strings.Contains(flat(string(readme)), want) {
		t.Errorf("README lacks %q", want)
	}
}
