package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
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
	want := "Exit codes: 0 every item protected, 1 some item unprotected or unknown,\n2 usage error or output that could not be written."
	if !strings.Contains(usage, want) {
		t.Fatalf("usage text no longer states %q", want)
	}
}

func TestAuditExitCodes(t *testing.T) {
	p := finding.Finding{ID: "p", Status: finding.Protected, Evidence: "e"}
	u := finding.Finding{ID: "u", Status: finding.Unprotected, Evidence: "e"}
	k := finding.Finding{ID: "k", Status: finding.Unknown}
	cases := []struct {
		name string
		in   []finding.Finding
		want int
	}{
		{"all protected", []finding.Finding{p}, 0},
		{"unprotected", []finding.Finding{p, u}, 1},
		{"unknown", []finding.Finding{p, k}, 1},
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
	} {
		code, out, _ := runArgs(args...)
		if code != 0 || !strings.Contains(out, "Exit codes:") {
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

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestOutputWriteErrorExitsTwo(t *testing.T) {
	stubAudit(t, finding.Finding{Status: finding.Protected, Evidence: "e"})
	if code := run([]string{"audit"}, failWriter{}, io.Discard); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
}
