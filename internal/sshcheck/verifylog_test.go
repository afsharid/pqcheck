package sshcheck

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/report"
)

// rawControl reports whether s holds ESC or U+202E as they are.
func rawControl(s string) bool { return strings.ContainsAny(s, "\x1b\u202e") }

// U2 of round U: the host, the --ssh path and the HostName that ssh -G
// prints reach the verify log escaped, and the log still names the client
// and the server before pqcheck runs or contacts them.
func TestVerifyLogEscapesHostPathAndHostName(t *testing.T) {
	fakeSSH(t, func(args ...string) (string, string, error) {
		if args[0] == "-V" {
			return "", "OpenSSH_test\n", nil
		}
		return "", "", errors.New("stop after -G")
	})
	// Windows refuses control characters in file names; U+202E it accepts.
	name := "ssh\x1b[31m\u202egp"
	if runtime.GOOS == "windows" {
		name = "ssh\u202egp.exe"
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"a\u202eb", "a\x1b[31mb"} {
		var log bytes.Buffer
		Verifier{Log: &log, SSH: path, Options: fakeOpts(t)}.Verify(context.Background(), host)
		got := log.String()
		if rawControl(got) || !strings.HasPrefix(got, "reading the ssh configuration for a") ||
			!strings.Contains(got, `\u202e`) {
			t.Errorf("host %q: log %q", host, got)
		}
	}

	var log bytes.Buffer
	dials := 0
	v := Verifier{Log: &log, Dial: func(context.Context, string, string) (net.Conn, error) {
		dials++
		return nil, errors.New("no network in this test")
	}}
	// A HostName outside the accepted form is unknown before connecting:
	// nothing is dialed, nothing is logged, and the reason in evidence
	// and detail holds no raw control or bidirectional byte.
	c := Client{Hostname: "h\x1bc\u202eh", Port: "22", Kex: []string{hybrid},
		UserKnownHosts: []string{filepath.Join(t.TempDir(), "missing")}}
	f := v.VerifyClient(context.Background(), "alias", c)
	got := log.String()
	if dials != 0 || f.Status != finding.Unknown {
		t.Fatalf("dials %d, finding %+v", dials, f)
	}
	if got != "" {
		t.Errorf("HostName: log %q; want nothing printed before connecting", got)
	}
	if rawControl(report.Escape(f.Evidence)) || rawControl(report.Escape(f.Detail)) {
		t.Errorf("HostName: evidence %q or detail %q holds a raw control byte", f.Evidence, f.Detail)
	}
}
