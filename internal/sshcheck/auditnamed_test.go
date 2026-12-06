package sshcheck

import (
	"bytes"
	"context"
	"encoding/json"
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
	"github.com/afsharid/pqcheck/internal/report"
)

// hybridFirst is a fake client's built-in order for a capable default.
var hybridFirst = []string{"mlkem768x25519-sha256", "curve25519-sha256", "ecdh-sha2-nistp256"}

// namedHome installs one fake client with home as its home and account
// home, and returns the home plus a hook for the ssh calls audit makes.
func namedHome(t *testing.T, fc *fakeClient) (home string, calls *[][]string) {
	t.Helper()
	home = fakeHome(t, map[string]*fakeClient{"/fake/bin/ssh": fc})
	var seen [][]string
	inner := runSSH
	runSSH = func(ctx context.Context, path string, args ...string) ([]byte, []byte, error) {
		seen = append(seen, append([]string{path}, args...))
		return inner(ctx, path, args...)
	}
	return home, &seen
}

// sshRuns is the list of ssh invocations audit made, per call the
// argument list.
func sshRuns(calls *[][]string) []string {
	var out []string
	for _, c := range *calls {
		out = append(out, strings.Join(c[1:], " "))
	}
	return out
}

// probeRuns counts the ssh calls audit's named-host check made: every
// run after -V and the two default probes.
func probeRuns(t *testing.T, calls *[][]string) []string {
	t.Helper()
	var out [][]string
	for _, c := range *calls {
		args := c[1:]
		if slices.Contains(args, "-Q") || slices.Contains(args, "none") {
			t.Errorf("audit ran %q: only -V and -G are allowed", strings.Join(c, " "))
		}
		if slices.Contains(args, "-G") {
			out = append(out, args)
		}
	}
	if len(out) < 2 || out[0][len(out[0])-1] != placeholderA || out[1][len(out[1])-1] != placeholderB {
		t.Fatalf("audit made no default probes: %q", sshRuns(calls))
	}
	var named []string
	for _, args := range out[2:] {
		named = append(named, strings.Join(args, " "))
	}
	return named
}

// REAL ssh. audit's named-host check on every client found: a named host
// that keeps its own classical order is named with its first preference
// and the reason; a file the allowlist refuses reports its named hosts
// unchecked; on a client that lists a hybrid, a capable default next to
// a classical named host narrows the detail. Status and exit code never
// change; nothing is written, under read-only permissions too.
func TestAuditRealSSHNamedHosts(t *testing.T) {
	for _, c := range realClients(t) {
		t.Run(c, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			hy, _ := clientHybrids(ctx, c)

			// Every client, 9.5p2 included: a classical default, and
			// app.example keeps its own classical order, which differs
			// from the default's.
			t.Run("classical named host", func(t *testing.T) {
				dir := t.TempDir()
				cfg := writeFile(t, filepath.Join(dir, ".ssh", "config"),
					"Host app.example\n    KexAlgorithms ecdh-sha2-nistp256\nHost *\n    KexAlgorithms curve25519-sha256\n")
				f := Audit(ctx, Options{ConfigFile: cfg, Clients: []string{c}})[0]
				if f.Status != finding.Unprotected {
					t.Fatalf("status %s: %+v", f.Status, f)
				}
				if code := report.ExitCode([]finding.Finding{f}); code != 1 {
					t.Fatalf("exit code %d, want 1", code)
				}
				nh := f.NamedHosts
				if nh == nil || !nh.Checked {
					t.Fatalf("named hosts: %+v", nh)
				}
				if len(nh.Classical) != 1 || nh.Classical[0].Host != "app.example" ||
					nh.Classical[0].FirstPreference != "ecdh-sha2-nistp256" ||
					nh.Classical[0].Reason != "has its own setting" {
					t.Fatalf("classical: %+v", nh.Classical)
				}
				if nh.Hybrid != 0 || nh.StayedClassical != 1 || nh.Limit != maxHosts {
					t.Fatalf("counts: %+v", nh)
				}
				if want := "0 hybrid, 1 stayed classical (user config only; system configs, Include files, wildcard patterns, and hosts past 32 are not checked)"; nh.Summary != want {
					t.Fatalf("summary %q, want %q", nh.Summary, want)
				}
				var text, js bytes.Buffer
				if err := report.Render(&text, []finding.Finding{f}, report.Text); err != nil {
					t.Fatal(err)
				}
				for _, want := range []string{
					"  host app.example: ecdh-sha2-nistp256 (has its own setting)\n",
					"  named hosts: 0 hybrid, 1 stayed classical (user config only;",
				} {
					if !strings.Contains(text.String(), want) {
						t.Fatalf("text output lacks %q:\n%s", want, text.String())
					}
				}
				if err := report.Render(&js, []finding.Finding{f}, report.JSON); err != nil {
					t.Fatal(err)
				}
				var decoded []finding.Finding
				if err := json.Unmarshal(js.Bytes(), &decoded); err != nil {
					t.Fatalf("invalid JSON: %v\n%s", err, js.String())
				}
				if len(decoded) != 1 || decoded[0].NamedHosts == nil ||
					len(decoded[0].NamedHosts.Classical) != 1 ||
					decoded[0].NamedHosts.Classical[0].Host != "app.example" {
					t.Fatalf("JSON named_hosts lost:\n%s", js.String())
				}
			})

			// Every client: a quoted Host line is one ssh accepts but the
			// allowlist refuses, so named hosts stay unchecked — never a
			// silent "0 hybrid, 0 stayed classical".
			t.Run("allowlist refusal", func(t *testing.T) {
				dir := t.TempDir()
				cfg := writeFile(t, filepath.Join(dir, ".ssh", "config"),
					"Host \"app.example\"\n    KexAlgorithms curve25519-sha256\nHost *\n    KexAlgorithms curve25519-sha256\n")
				f := Audit(ctx, Options{ConfigFile: cfg, Clients: []string{c}})[0]
				if f.Status != finding.Unprotected {
					t.Fatalf("status %s: %+v", f.Status, f)
				}
				if code := report.ExitCode([]finding.Finding{f}); code != 1 {
					t.Fatalf("exit code %d, want 1", code)
				}
				nh := f.NamedHosts
				if nh == nil || nh.Checked || nh.NotChecked == "" {
					t.Fatalf("named hosts: %+v", nh)
				}
				if !strings.Contains(nh.NotChecked, "line 1") {
					t.Fatalf("not_checked %q does not name the line", nh.NotChecked)
				}
				if nh.Summary != "not checked ("+nh.NotChecked+")" {
					t.Fatalf("summary %q", nh.Summary)
				}
				var text, js bytes.Buffer
				if err := report.Render(&text, []finding.Finding{f}, report.Text); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(text.String(), "  named hosts: not checked (line 1") {
					t.Fatalf("text lacks the not-checked line:\n%s", text.String())
				}
				if strings.Contains(text.String(), "0 hybrid, 0 stayed classical") {
					t.Fatalf("an unchecked check printed counts:\n%s", text.String())
				}
				if err := report.Render(&js, []finding.Finding{f}, report.JSON); err != nil {
					t.Fatal(err)
				}
				var decoded []struct {
					NamedHosts map[string]json.RawMessage `json:"named_hosts"`
				}
				if err := json.Unmarshal(js.Bytes(), &decoded); err != nil {
					t.Fatalf("invalid JSON: %v\n%s", err, js.String())
				}
				if len(decoded) != 1 || decoded[0].NamedHosts == nil {
					t.Fatalf("named_hosts missing:\n%s", js.String())
				}
				for k := range decoded[0].NamedHosts {
					switch k {
					case "checked", "not_checked", "summary":
					default:
						t.Fatalf("unchecked named_hosts carries %q:\n%s", k, js.String())
					}
				}
			})

			// Only where the client lists a hybrid: a hybrid-first
			// default next to a classical named host stays capable, and
			// the detail narrows instead of standing alone.
			t.Run("capable with classical named host", func(t *testing.T) {
				if len(hy) == 0 {
					t.Skipf("%s lists no hybrid", c)
				}
				dir := t.TempDir()
				cfg := writeFile(t, filepath.Join(dir, ".ssh", "config"),
					"Host app.example\n    KexAlgorithms curve25519-sha256\nHost *\n    KexAlgorithms ^"+hy[0]+"\n")
				f := Audit(ctx, Options{ConfigFile: cfg, Clients: []string{c}})[0]
				if f.Status != finding.Capable {
					t.Fatalf("status %s: %+v", f.Status, f)
				}
				if code := report.ExitCode([]finding.Finding{f}); code != 0 {
					t.Fatalf("exit code %d, want 0", code)
				}
				nh := f.NamedHosts
				if nh == nil || !nh.Checked || nh.StayedClassical != 1 || len(nh.Classical) != 1 ||
					nh.Classical[0].Host != "app.example" ||
					nh.Classical[0].FirstPreference != "curve25519-sha256" ||
					nh.Classical[0].Reason != "has its own setting" {
					t.Fatalf("named hosts: %+v", nh)
				}
				for _, want := range []string{
					"the client's default for hosts without their own settings is set to offer a hybrid post-quantum exchange first",
					"while 1 named host in the user config stayed classical",
					"run `pqcheck verify ssh <host>`",
				} {
					if !strings.Contains(f.Detail, want) {
						t.Fatalf("detail lacks %q: %q", want, f.Detail)
					}
				}
				if strings.HasPrefix(f.Detail, "the client is set to offer a hybrid post-quantum exchange first") {
					t.Fatalf("unscoped capable sentence: %q", f.Detail)
				}
			})

			// Only where the client lists a hybrid: a capable default on
			// a file the allowlist refuses leaves the named hosts
			// unchecked — still capable, still exit 0, never a count.
			t.Run("capable allowlist refusal", func(t *testing.T) {
				if len(hy) == 0 {
					t.Skipf("%s lists no hybrid", c)
				}
				dir := t.TempDir()
				cfg := writeFile(t, filepath.Join(dir, ".ssh", "config"),
					"Host \"app.example\"\n    KexAlgorithms curve25519-sha256\nHost *\n    KexAlgorithms ^"+hy[0]+"\n")
				f := Audit(ctx, Options{ConfigFile: cfg, Clients: []string{c}})[0]
				if f.Status != finding.Capable {
					t.Fatalf("status %s: %+v", f.Status, f)
				}
				if code := report.ExitCode([]finding.Finding{f}); code != 0 {
					t.Fatalf("exit code %d, want 0", code)
				}
				nh := f.NamedHosts
				if nh == nil || nh.Checked || nh.NotChecked == "" {
					t.Fatalf("named hosts: %+v", nh)
				}
				if !strings.Contains(f.Detail, "while named hosts in the user config were not checked") {
					t.Fatalf("detail not narrowed: %q", f.Detail)
				}
				var text, js bytes.Buffer
				if err := report.Render(&text, []finding.Finding{f}, report.Text); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(text.String(), "  named hosts: not checked (line 1") {
					t.Fatalf("text lacks the not-checked line:\n%s", text.String())
				}
				if strings.Contains(text.String(), "0 hybrid") {
					t.Fatalf("an unchecked check printed counts:\n%s", text.String())
				}
				if err := report.Render(&js, []finding.Finding{f}, report.JSON); err != nil {
					t.Fatal(err)
				}
				var decoded []struct {
					NamedHosts map[string]json.RawMessage `json:"named_hosts"`
				}
				if err := json.Unmarshal(js.Bytes(), &decoded); err != nil {
					t.Fatalf("invalid JSON: %v\n%s", err, js.String())
				}
				if len(decoded) != 1 || decoded[0].NamedHosts == nil {
					t.Fatalf("named_hosts missing:\n%s", js.String())
				}
				for k := range decoded[0].NamedHosts {
					switch k {
					case "checked", "not_checked", "summary":
					default:
						t.Fatalf("unchecked named_hosts carries %q:\n%s", k, js.String())
					}
				}
			})

			// POSIX only: under read-only permissions audit runs both
			// output formats without writing a byte anywhere.
			t.Run("writes nothing", func(t *testing.T) {
				if runtime.GOOS == "windows" {
					t.Skip("POSIX modes")
				}
				dir := t.TempDir()
				sshdir := filepath.Join(dir, ".ssh")
				if err := os.MkdirAll(sshdir, 0o700); err != nil {
					t.Fatal(err)
				}
				cfg := filepath.Join(sshdir, "config")
				if err := os.WriteFile(cfg, []byte(
					"Host app.example\n    KexAlgorithms ecdh-sha2-nistp256\nHost *\n    KexAlgorithms curve25519-sha256\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(cfg, 0o400); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(sshdir, 0o500); err != nil {
					t.Fatal(err)
				}
				defer func() {
					os.Chmod(cfg, 0o600)
					os.Chmod(sshdir, 0o700)
				}()
				before := tree(t, dir)
				fs := Audit(ctx, Options{ConfigFile: cfg, Clients: []string{c}})
				if code := report.ExitCode(fs); code != 1 {
					t.Fatalf("exit code %d, want 1", code)
				}
				var out bytes.Buffer
				if err := report.Render(&out, fs, report.Text); err != nil {
					t.Fatal(err)
				}
				if err := report.Render(&out, fs, report.JSON); err != nil {
					t.Fatal(err)
				}
				if got := tree(t, dir); got != before {
					t.Fatalf("audit wrote under read-only permissions\nbefore:\n%s\nafter:\n%s", before, got)
				}
			})
		})
	}
}

// REAL ssh. Every client resolves 32 literal named hosts — the named-
// host check's own 30-second budget — all under one context shared by
// the clients, and each client's wall time is logged.
func TestAuditRealSSH32NamedHosts(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, c := range realClients(t) {
		t.Run(c, func(t *testing.T) {
			dir := t.TempDir()
			var cfg strings.Builder
			for i := 1; i <= maxHosts; i++ {
				fmt.Fprintf(&cfg, "Host h%02d.example\n    KexAlgorithms ecdh-sha2-nistp256\n", i)
			}
			cfg.WriteString("Host *\n    KexAlgorithms curve25519-sha256\n")
			path := writeFile(t, filepath.Join(dir, ".ssh", "config"), cfg.String())
			start := time.Now()
			f := Audit(ctx, Options{ConfigFile: path, Clients: []string{c}})[0]
			t.Logf("audit with %d named hosts on %s took %s", maxHosts, c, time.Since(start))
			if f.Status != finding.Unprotected {
				t.Fatalf("status %s: %+v", f.Status, f)
			}
			nh := f.NamedHosts
			if nh == nil || !nh.Checked || nh.StayedClassical != maxHosts ||
				len(nh.Classical) != maxHosts || nh.Hybrid != 0 {
				t.Fatalf("named hosts: %+v", nh)
			}
		})
	}
}

// FAKE ssh. A capable default plus a named host with its own classical
// KexAlgorithms: the finding stays capable, names the host, narrows the
// detail, and ran exactly -V, the two default -G probes and one -G for
// the named host — never -Q or -F none — writing no file.
func TestAuditFakeSSHNamedHostClassical(t *testing.T) {
	home, calls := namedHome(t, &fakeClient{list: withHybrid, deflt: hybridFirst})
	writeCfg(t, home, "Host app.example\n    KexAlgorithms curve25519-sha256\n")
	before := tree(t, home)
	f := auditOne(t, Options{Clients: []string{"/fake/bin/ssh"}})
	if f.Status != finding.Capable {
		t.Fatalf("status %s: %+v", f.Status, f)
	}
	nh := f.NamedHosts
	if nh == nil || !nh.Checked {
		t.Fatalf("named hosts: %+v", nh)
	}
	if nh.Hybrid != 0 || nh.StayedClassical != 1 || nh.Limit != maxHosts {
		t.Fatalf("counts: %+v", nh)
	}
	if len(nh.Classical) != 1 || nh.Classical[0] != (finding.NamedHost{
		Host: "app.example", FirstPreference: "curve25519-sha256", Reason: "has its own setting"}) {
		t.Fatalf("classical: %+v", nh.Classical)
	}
	if want := "0 hybrid, 1 stayed classical (user config only; system configs, Include files, wildcard patterns, and hosts past 32 are not checked)"; nh.Summary != want {
		t.Fatalf("summary %q, want %q", nh.Summary, want)
	}
	if !strings.Contains(f.Detail, "while 1 named host in the user config stayed classical") {
		t.Fatalf("detail not narrowed: %q", f.Detail)
	}
	if got := probeRuns(t, calls); len(got) != 1 || !strings.HasSuffix(got[0], "-G app.example") {
		t.Fatalf("named-host runs %q; all runs %q", got, sshRuns(calls))
	}
	if after := tree(t, home); after != before {
		t.Fatalf("audit wrote a file\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

// FAKE ssh. A named host with no KexAlgorithms of its own takes the
// classical default: its order equals the default's, so the reason says
// so instead of claiming a setting of its own.
func TestAuditFakeSSHNamedHostSameOrder(t *testing.T) {
	home, calls := namedHome(t, &fakeClient{list: withHybrid, deflt: classicalFirst})
	writeCfg(t, home, "Host app.example\n    User git\n")
	f := auditOne(t, Options{Clients: []string{"/fake/bin/ssh"}})
	if f.Status != finding.Unprotected {
		t.Fatalf("status %s: %+v", f.Status, f)
	}
	nh := f.NamedHosts
	if nh == nil || !nh.Checked {
		t.Fatalf("named hosts: %+v", nh)
	}
	if len(nh.Classical) != 1 || nh.Classical[0] != (finding.NamedHost{
		Host: "app.example", FirstPreference: "curve25519-sha256", Reason: "same classical order as default"}) {
		t.Fatalf("classical: %+v", nh.Classical)
	}
	if got := probeRuns(t, calls); len(got) != 1 || !strings.HasSuffix(got[0], "-G app.example") {
		t.Fatalf("named-host runs %q; all runs %q", got, sshRuns(calls))
	}
}

// FAKE ssh. A capable default plus a named host that keeps a hybrid
// first: the summary counts it and the detail keeps its old form.
func TestAuditFakeSSHNamedHostHybrid(t *testing.T) {
	home, _ := namedHome(t, &fakeClient{list: withHybrid, deflt: hybridFirst})
	writeCfg(t, home, "Host app.example\n    KexAlgorithms ^mlkem768x25519-sha256\n")
	f := auditOne(t, Options{Clients: []string{"/fake/bin/ssh"}})
	if f.Status != finding.Capable {
		t.Fatalf("status %s: %+v", f.Status, f)
	}
	nh := f.NamedHosts
	if nh == nil || !nh.Checked || nh.Hybrid != 1 || nh.StayedClassical != 0 || len(nh.Classical) != 0 {
		t.Fatalf("named hosts: %+v", nh)
	}
	if want := "1 hybrid, 0 stayed classical (user config only; system configs, Include files, wildcard patterns, and hosts past 32 are not checked)"; nh.Summary != want {
		t.Fatalf("summary %q, want %q", nh.Summary, want)
	}
	if want := "the client is set to offer a hybrid post-quantum exchange first"; !strings.HasPrefix(f.Detail, want) {
		t.Fatalf("detail changed: %q", f.Detail)
	}
}

// FAKE ssh. A host resolved after a classical one whose first
// preference is not in the table makes the whole check not checked:
// the reported value carries no counts and no classical list, and text
// and JSON say the same thing — the reason, never a partial result.
func TestAuditFakeSSHNamedHostMidFailureLeavesNoPartial(t *testing.T) {
	list := append(slices.Clone(withHybrid), "future-kex@example.com")
	home, _ := namedHome(t, &fakeClient{list: list, deflt: hybridFirst})
	writeCfg(t, home,
		"Host a.example\n    KexAlgorithms curve25519-sha256\n"+
			"Host b.example\n    KexAlgorithms future-kex@example.com\n"+
			"Host c.example\n    KexAlgorithms ecdh-sha2-nistp256\n")
	f := auditOne(t, Options{Clients: []string{"/fake/bin/ssh"}})
	if f.Status != finding.Capable {
		t.Fatalf("status %s: %+v", f.Status, f)
	}
	nh := f.NamedHosts
	if nh == nil || nh.Checked || nh.NotChecked == "" ||
		len(nh.Classical) != 0 || nh.Hybrid != 0 || nh.StayedClassical != 0 {
		t.Fatalf("named hosts: %+v", nh)
	}
	if !strings.Contains(nh.NotChecked, "b.example") {
		t.Fatalf("not_checked %q does not name the host", nh.NotChecked)
	}
	var text, js bytes.Buffer
	if err := report.Render(&text, []finding.Finding{f}, report.Text); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text.String(), "  host ") {
		t.Fatalf("an unchecked check printed a host line:\n%s", text.String())
	}
	if !strings.Contains(text.String(), "  named hosts: not checked (") {
		t.Fatalf("text lacks the not-checked line:\n%s", text.String())
	}
	if err := report.Render(&js, []finding.Finding{f}, report.JSON); err != nil {
		t.Fatal(err)
	}
	var decoded []struct {
		NamedHosts map[string]json.RawMessage `json:"named_hosts"`
	}
	if err := json.Unmarshal(js.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, js.String())
	}
	if len(decoded) != 1 || decoded[0].NamedHosts == nil {
		t.Fatalf("named_hosts missing:\n%s", js.String())
	}
	for k := range decoded[0].NamedHosts {
		switch k {
		case "checked", "not_checked", "summary":
		default:
			t.Fatalf("unchecked named_hosts carries %q:\n%s", k, js.String())
		}
	}
}

// FAKE ssh. A file the allowlist refuses: named hosts are not checked,
// the detail narrows even so, and no ssh -G runs for a named host.
func TestAuditFakeSSHNamedHostsNotChecked(t *testing.T) {
	home, calls := namedHome(t, &fakeClient{list: withHybrid, deflt: hybridFirst})
	writeCfg(t, home, "Host \"app.example\"\n    KexAlgorithms curve25519-sha256\n")
	f := auditOne(t, Options{Clients: []string{"/fake/bin/ssh"}})
	if f.Status != finding.Capable {
		t.Fatalf("status %s: %+v", f.Status, f)
	}
	nh := f.NamedHosts
	if nh == nil || nh.Checked || nh.NotChecked == "" {
		t.Fatalf("named hosts: %+v", nh)
	}
	if !strings.HasPrefix(nh.Summary, "not checked (") || strings.Contains(nh.Summary, "hybrid") {
		t.Fatalf("summary %q", nh.Summary)
	}
	if !strings.Contains(f.Detail, "while named hosts in the user config were not checked") {
		t.Fatalf("detail not narrowed: %q", f.Detail)
	}
	if got := probeRuns(t, calls); len(got) != 0 {
		t.Fatalf("%d named-host runs, want 0: %q", len(got), got)
	}
}

// FAKE ssh. A named host ssh -G cannot answer, or one whose first
// preference is not in pqcheck's table, makes the whole named-host
// check "not checked" — never a wrong count.
func TestAuditFakeSSHNamedHostErrors(t *testing.T) {
	for name, cfg := range map[string]string{
		"resolve fails":  "Host bad.example\n    KexAlgorithms curve25519-sha256\nHost app.example\n    KexAlgorithms ecdh-sha2-nistp256\n",
		"unlisted first": "Host app.example\n    KexAlgorithms future-kex@example.com\n",
	} {
		t.Run(name, func(t *testing.T) {
			list := slices.Clone(withHybrid)
			if name == "unlisted first" {
				list = append(list, "future-kex@example.com")
			}
			home, _ := namedHome(t, &fakeClient{list: list, deflt: hybridFirst})
			writeCfg(t, home, cfg)
			inner := runSSH
			runSSH = func(ctx context.Context, path string, args ...string) ([]byte, []byte, error) {
				if name == "resolve fails" && args[len(args)-1] == "bad.example" {
					return nil, []byte("cannot resolve"), errors.New("exit status 255")
				}
				return inner(ctx, path, args...)
			}
			f := auditOne(t, Options{Clients: []string{"/fake/bin/ssh"}})
			if f.Status != finding.Capable {
				t.Fatalf("status %s: %+v", f.Status, f)
			}
			nh := f.NamedHosts
			if nh == nil || nh.Checked || nh.NotChecked == "" {
				t.Fatalf("named hosts: %+v", nh)
			}
			switch name {
			case "resolve fails":
				if !strings.Contains(nh.NotChecked, "bad.example") {
					t.Fatalf("not_checked %q does not name the host", nh.NotChecked)
				}
			case "unlisted first":
				if !strings.Contains(nh.NotChecked, "app.example") ||
					!strings.Contains(nh.NotChecked, "not in pqcheck's key exchange table") {
					t.Fatalf("not_checked %q", nh.NotChecked)
				}
			}
		})
	}
}

// FAKE ssh. The named-host check counts what it did not look at:
// Include lines, wildcard patterns and names past the 32-host limit,
// in the same wording fix prints.
func TestAuditFakeSSHNamedHostScope(t *testing.T) {
	home, calls := namedHome(t, &fakeClient{list: withHybrid, deflt: hybridFirst})
	var b strings.Builder
	b.WriteString("Host *.wild.example\n    User x\nHost app.example\n    KexAlgorithms curve25519-sha256\n")
	inc := filepath.ToSlash(filepath.Join(t.TempDir(), "none.conf"))
	b.WriteString("Include " + inc + "\n")
	// app.example plus maxHosts literal names: 33 names, 32 checked.
	for i := 0; i < maxHosts; i++ {
		fmt.Fprintf(&b, "Host h%02d\n    KexAlgorithms ecdh-sha2-nistp256\n", i)
	}
	writeCfg(t, home, b.String())
	f := auditOne(t, Options{Clients: []string{"/fake/bin/ssh"}})
	if f.Status != finding.Capable {
		t.Fatalf("status %s: %+v", f.Status, f)
	}
	nh := f.NamedHosts
	if nh == nil || !nh.Checked {
		t.Fatalf("named hosts: %+v", nh)
	}
	if nh.UncheckedIncludes != 1 || nh.UncheckedWildcards != 1 || nh.UncheckedPastLimit != 1 {
		t.Fatalf("counters: %+v", nh)
	}
	if want := "0 hybrid, 32 stayed classical; not checked in user config: hosts in 1 Include line(s), 1 wildcard pattern(s), 1 named host(s) past the 32-host limit (system configs, Include files, wildcard patterns, and hosts past 32 are not checked)"; nh.Summary != want {
		t.Fatalf("summary\n%q\nwant\n%q", nh.Summary, want)
	}
	// Stayed-classical named hosts narrow the detail before the
	// unchecked entries do.
	if !strings.Contains(f.Detail, "in the user config stayed classical") {
		t.Fatalf("detail not narrowed: %q", f.Detail)
	}
	if got := probeRuns(t, calls); len(got) != maxHosts {
		t.Fatalf("%d named-host runs, want %d", len(got), maxHosts)
	}
}

// FAKE ssh. Everything checked stayed hybrid but part of the config
// went unchecked — a 33rd named host past the limit, or wildcard
// patterns: the capable sentence narrows to "some entries" instead of
// standing alone, so a hybrid check never claims the whole config.
func TestAuditFakeSSHNamedHostUncheckedOnly(t *testing.T) {
	t.Run("past the limit", func(t *testing.T) {
		home, calls := namedHome(t, &fakeClient{list: withHybrid, deflt: hybridFirst})
		var b strings.Builder
		for i := 0; i < maxHosts; i++ {
			fmt.Fprintf(&b, "Host h%02d\n    KexAlgorithms ^mlkem768x25519-sha256\n", i)
		}
		// The 33rd name stays classical but past the limit: counted,
		// not resolved.
		b.WriteString("Host zz.example\n    KexAlgorithms curve25519-sha256\n")
		writeCfg(t, home, b.String())
		f := auditOne(t, Options{Clients: []string{"/fake/bin/ssh"}})
		if f.Status != finding.Capable {
			t.Fatalf("status %s: %+v", f.Status, f)
		}
		nh := f.NamedHosts
		if nh == nil || !nh.Checked || nh.Hybrid != maxHosts || nh.StayedClassical != 0 ||
			nh.UncheckedPastLimit != 1 {
			t.Fatalf("named hosts: %+v", nh)
		}
		if want := "32 hybrid, 0 stayed classical; not checked in user config: 1 named host(s) past the 32-host limit (system configs, Include files, wildcard patterns, and hosts past 32 are not checked)"; nh.Summary != want {
			t.Fatalf("summary\n%q\nwant\n%q", nh.Summary, want)
		}
		if !strings.Contains(f.Detail, "while some entries in the user config were not checked") {
			t.Fatalf("detail not narrowed: %q", f.Detail)
		}
		if got := probeRuns(t, calls); len(got) != maxHosts {
			t.Fatalf("%d named-host runs, want %d", len(got), maxHosts)
		}
	})
	t.Run("wildcard only", func(t *testing.T) {
		home, calls := namedHome(t, &fakeClient{list: withHybrid, deflt: hybridFirst})
		writeCfg(t, home, "Host *.corp.example\n    User git\n")
		f := auditOne(t, Options{Clients: []string{"/fake/bin/ssh"}})
		if f.Status != finding.Capable {
			t.Fatalf("status %s: %+v", f.Status, f)
		}
		nh := f.NamedHosts
		if nh == nil || !nh.Checked || nh.UncheckedWildcards != 1 {
			t.Fatalf("named hosts: %+v", nh)
		}
		if !strings.Contains(f.Detail, "while some entries in the user config were not checked") {
			t.Fatalf("detail not narrowed: %q", f.Detail)
		}
		if got := probeRuns(t, calls); len(got) != 0 {
			t.Fatalf("%d named-host runs, want 0: %q", len(got), got)
		}
	})
}

// FAKE ssh. A ConfigFile that is not there — the `ssh -F none` run —
// counts as no user config, the same answer fix gives a missing file:
// checked, 0/0, and the capable sentence standing alone.
func TestAuditFakeSSHConfigFileNone(t *testing.T) {
	fakeHome(t, map[string]*fakeClient{"/fake/bin/ssh": {list: withHybrid, deflt: hybridFirst}})
	f := auditOne(t, Options{ConfigFile: "none", Clients: []string{"/fake/bin/ssh"}})
	if f.Status != finding.Capable {
		t.Fatalf("status %s: %+v", f.Status, f)
	}
	nh := f.NamedHosts
	if nh == nil || !nh.Checked || nh.Hybrid != 0 || nh.StayedClassical != 0 ||
		!strings.HasPrefix(nh.Summary, "0 hybrid, 0 stayed classical (user config only;") {
		t.Fatalf("named hosts: %+v", nh)
	}
	if want := "the client is set to offer a hybrid post-quantum exchange first"; !strings.HasPrefix(f.Detail, want) {
		t.Fatalf("detail changed: %q", f.Detail)
	}
}

// FAKE ssh. The client read no user config at all: the check reports
// 0/0 and runs no extra ssh -G.
func TestAuditFakeSSHNoUserConfig(t *testing.T) {
	home, calls := namedHome(t, &fakeClient{list: withHybrid, deflt: hybridFirst})
	before := tree(t, home)
	f := auditOne(t, Options{Clients: []string{"/fake/bin/ssh"}})
	if f.Status != finding.Capable {
		t.Fatalf("status %s: %+v", f.Status, f)
	}
	nh := f.NamedHosts
	if nh == nil || !nh.Checked {
		t.Fatalf("named hosts: %+v", nh)
	}
	if nh.Hybrid != 0 || nh.StayedClassical != 0 ||
		!strings.HasPrefix(nh.Summary, "0 hybrid, 0 stayed classical (user config only;") {
		t.Fatalf("named hosts: %+v", nh)
	}
	if got := probeRuns(t, calls); len(got) != 0 {
		t.Fatalf("%d named-host runs, want 0: %q", len(got), got)
	}
	if after := tree(t, home); after != before {
		t.Fatalf("audit wrote a file\nbefore:\n%s\nafter:\n%s", before, after)
	}
}
