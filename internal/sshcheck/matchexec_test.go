package sshcheck

import (
	"context"
	"errors"
	"fmt"
	"net"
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

// These tests run the real ssh clients found on this machine. A config
// whose "Match exec" would create a marker file must give unknown and leave
// no marker, for audit and for verify.

// spellings are the ways of writing "Match exec" that OpenSSH_10.5p1 runs
// (docs/FACTS.md, "ssh -G side effects"). %s is the command.
var spellings = map[string]string{
	"plain":               "Match exec \"%s\"",
	"exec equals":         "Match exec=\"%s\"",
	"single quotes":       "Match 'exec' '%s'",
	"quoted keyword":      "\"Match\" exec \"%s\"",
	"match equals":        "Match=exec \"%s\"",
	"negated":             "Match !exec \"%s\"",
	"CR after Match":      "Match\rexec \"%s\"",
	"leading =":           "=Match exec \"%s\"",
	"leading empty quote": "\"\" Match exec \"%s\"",
}

// includeSpellings put the Match exec line in another file: {inc} is that
// file, {dir} a directory whose only file "a" holds the same line.
var includeSpellings = map[string]string{
	"include dquote":      "Include \"{inc}\"",
	"include squote":      "Include '{inc}'",
	"CR after Include":    "Include\r{inc}",
	"leading = Include":   "=Include {inc}",
	"empty quote Include": "\"\" Include {inc}",
	"bracket glob":        "Include {dir}/[!x]*",
}

// plainIncludes are the spellings whose Include the prescan must resolve
// and read itself: there a refusal must be errMatchExec.
var plainIncludes = map[string]bool{"include dquote": true, "include squote": true,
	"windows backslash": true, "windows upper glob": true}

func init() {
	if runtime.GOOS == "windows" {
		// {incbs} is {inc} with backslashes, {incnodrive} without "C:".
		includeSpellings["windows backslash"] = "Include {incbs}"
		includeSpellings["windows driveless"] = "Include {incnodrive}"
		includeSpellings["windows upper glob"] = "Include {dir}/A*"
	}
}

// matchExecConfigs writes one config per spelling; each would create its
// own marker file.
func matchExecConfigs(t *testing.T) map[string][2]string {
	t.Helper()
	out := map[string][2]string{}
	for name, tmpl := range spellings {
		dir := t.TempDir()
		marker := filepath.ToSlash(filepath.Join(dir, "marker"))
		cfg := filepath.ToSlash(filepath.Join(dir, "config"))
		body := fmt.Sprintf(tmpl, "echo x > "+marker) + "\n  KexAlgorithms curve25519-sha256\n"
		if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		out[name] = [2]string{cfg, marker}
	}
	for name, tmpl := range includeSpellings {
		dir := t.TempDir()
		marker := filepath.ToSlash(filepath.Join(dir, "marker"))
		inc := filepath.ToSlash(filepath.Join(dir, "inc"))
		sub := filepath.ToSlash(filepath.Join(dir, "d"))
		cfg := filepath.ToSlash(filepath.Join(dir, "config"))
		line := []byte("Match exec \"echo x > " + marker + "\"\n")
		if err := os.Mkdir(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{inc, sub + "/a"} {
			if err := os.WriteFile(p, line, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		nodrive := inc
		if len(inc) > 2 && inc[1] == ':' {
			nodrive = inc[2:]
		}
		body := strings.NewReplacer("{incbs}", filepath.FromSlash(inc), "{incnodrive}", nodrive,
			"{inc}", inc, "{dir}", sub).Replace(tmpl) + "\n"
		if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		out[name] = [2]string{cfg, marker}
	}
	return out
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func realClients(t *testing.T) []string {
	cs := Clients()
	if len(cs) == 0 {
		t.Skip("no ssh client on this machine")
	}
	return cs
}

func TestRealSSHMatchExecNeverRuns(t *testing.T) {
	for _, c := range realClients(t) {
		t.Run(c, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			lax := runtime.GOOS == "windows"

			for name, pair := range matchExecConfigs(t) {
				cfg, marker := pair[0], pair[1]
				// Positive control: ssh itself, run plainly, does create the
				// marker. Without it a passing test would prove nothing.
				out, err := exec.CommandContext(ctx, c, "-F", cfg, "-o", "CanonicalizeHostname=no", "-G", placeholderA).CombinedOutput()
				ran := exists(marker)
				msg := fmt.Sprintf("control %s: marker created=%v (err %v, output %.200q)", name, ran, err, out)
				switch {
				case ran:
					t.Log(msg)
				case err != nil && name == "single quotes":
					// This client rejects the spelling itself — OpenSSH
					// 9.2p1 keeps the quotes in a Match criterion name
					// and answers Bad Match condition — so the spelling
					// reaches no exec there. Log, do not fail.
					t.Logf("control %s: %s rejects the spelling itself %s", name, c, msg)
				case !lax:
					t.Error(msg)
				default:
					t.Log(msg)
				}
				// Strict on every system: a spelling this client runs must be
				// refused by the prescan itself, so no other guard is needed.
				if ran {
					perr := prescan(c, cfg)
					switch {
					case perr == nil:
						t.Errorf("%s: %s runs this spelling, but prescan returned nil", name, c)
					case plainIncludes[name] && !errors.Is(perr, errMatchExec):
						// The prescan must have read the very file ssh read.
						t.Errorf("%s: %s runs this spelling; prescan = %v, want errMatchExec", name, c, perr)
					}
				}
			}

			// The contract: audit and verify run no command, for every spelling.
			for name, pair := range matchExecConfigs(t) {
				cfg, marker := pair[0], pair[1]
				fs := Audit(ctx, Options{ConfigFile: cfg, Clients: []string{c}})
				if len(fs) != 1 || fs[0].Status != finding.Unknown ||
					!(strings.Contains(fs[0].Detail, "Match exec") || strings.Contains(fs[0].Detail, "Include")) {
					t.Errorf("%s: audit: got %+v", name, fs)
				}
				v := Verifier{Log: &strings.Builder{}, SSH: c, Options: Options{ConfigFile: cfg},
					Dial: func(context.Context, string, string) (net.Conn, error) {
						t.Errorf("%s: verify dialled despite Match exec", name)
						return nil, net.ErrClosed
					}}
				if f := v.Verify(ctx, placeholderA); f.Status != finding.Unknown {
					t.Errorf("%s: verify: got %+v", name, f)
				}
				if exists(marker) {
					t.Errorf("%s: marker %s exists: a Match exec command ran", name, marker)
				}
			}

			// The environment guard alone, without the prescan. Windows' own
			// OpenSSH uses system() and ignores it; logged there, required
			// elsewhere.
			for name, pair := range matchExecConfigs(t) {
				cfg, marker := pair[0], pair[1]
				fs := Audit(ctx, Options{ConfigFile: cfg, Clients: []string{c}, skipPrescan: true})
				held := len(fs) == 1 && fs[0].Status == finding.Unknown && !exists(marker)
				msg := fmt.Sprintf("environment guard alone, %s, %s: held=%v marker=%v", c, name, held, exists(marker))
				if !held && !lax {
					t.Error(msg)
				} else {
					t.Log(msg)
				}
			}

			// A config without Match exec still works under the guard.
			// Shaped like Fedora's 50-redhat.conf: "Match final all" is not exec.
			plain := filepath.ToSlash(filepath.Join(t.TempDir(), "plain"))
			if err := os.WriteFile(plain, []byte("Match final all\n  KexAlgorithms curve25519-sha256\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			fs := Audit(ctx, Options{ConfigFile: plain, Clients: []string{c}})
			if len(fs) != 1 || fs[0].Status != finding.Unprotected || !strings.HasPrefix(fs[0].Evidence, "first preference: curve25519-sha256") {
				t.Errorf("plain config: got %+v", fs)
			}
		})
	}
}

// clientKex returns the client's `ssh -Q kex` list. Test configs that real
// ssh parses may name only algorithms the client lists: ssh -G exits 255 on
// an unknown KexAlgorithms name even in a block that does not apply
// (docs/FACTS.md), and OpenSSH before 9.9, such as Windows' 9.5p2, lists no
// mlkem768x25519-sha256.
func clientKex(t *testing.T, ctx context.Context, c string) []string {
	t.Helper()
	out, err := exec.CommandContext(ctx, c, "-Q", "kex").Output()
	if err != nil {
		t.Logf("%s -Q kex: %v", c, err)
		return nil
	}
	return strings.Fields(string(out))
}

// auditConfig runs audit for one client with the given config text.
func auditConfig(t *testing.T, ctx context.Context, c, body string) finding.Finding {
	t.Helper()
	cfg := filepath.ToSlash(filepath.Join(t.TempDir(), "config"))
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	fs := Audit(ctx, Options{ConfigFile: cfg, Clients: []string{c}})
	if len(fs) != 1 {
		t.Fatalf("%q: %d findings", body, len(fs))
	}
	return fs[0]
}

// Host or Match patterns that name the probe hosts made audit report a
// wrong protected (found by review on 523e0ec). With each, real ssh gives
// example.com curve25519-sha256 but the probes mlkem768x25519-sha256. The
// prescan stops these four before ssh parses them, so their mlkem name is
// harmless on any client.
func TestRealSSHProbePatterns(t *testing.T) {
	tail := "\n    KexAlgorithms mlkem768x25519-sha256\nHost *\n    KexAlgorithms curve25519-sha256\n"
	for _, c := range realClients(t) {
		t.Run(c, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			for _, head := range []string{
				"Host pqcheck.invalid pqcheckdefaultprobe",
				"Host p*",
				"Match host=pq*",
				"Match host \"pq*,x\"",
			} {
				if f := auditConfig(t, ctx, c, head+tail); f.Status != finding.Unknown || !strings.Contains(f.Detail, "probe name") {
					t.Errorf("%q: got %+v", head, f)
				}
			}
			// Control: a block for another host leaves the default classical.
			// Only names every client lists.
			control := "Host github.com\n    KexAlgorithms diffie-hellman-group14-sha256\nHost *\n    KexAlgorithms curve25519-sha256\n"
			if f := auditConfig(t, ctx, c, control); f.Status != finding.Unprotected ||
				!strings.HasPrefix(f.Evidence, "first preference: curve25519-sha256") {
				t.Errorf("control: got %+v", f)
			}
			// Second control with the hybrid, only where the client lists it.
			if slices.Contains(clientKex(t, ctx, c), "mlkem768x25519-sha256") {
				if f := auditConfig(t, ctx, c, "Host github.com"+tail); f.Status != finding.Unprotected ||
					!strings.HasPrefix(f.Evidence, "first preference: curve25519-sha256") {
					t.Errorf("mlkem control: got %+v", f)
				}
			} else {
				t.Logf("%s lists no mlkem768x25519-sha256; mlkem control skipped", c)
			}
		})
	}
}

// Match criteria that depend on the invocation hid a classical order from
// audit: real ssh gives curve25519-sha256 for c1 only with canonicalization
// on (audit turns it off) and for c4 only with user git (docs/FACTS.md).
// Only names and criteria OpenSSH_for_Windows_9.5p2 knows.
func TestRealSSHMatchCriteria(t *testing.T) {
	for _, c := range realClients(t) {
		t.Run(c, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			for name, body := range map[string]string{
				"c1": "CanonicalizeHostname yes\nMatch canonical\n    KexAlgorithms curve25519-sha256\n",
				"c4": "Match user git\n    KexAlgorithms curve25519-sha256\n",
			} {
				if f := auditConfig(t, ctx, c, body); f.Status != finding.Unknown || !strings.Contains(f.Detail, "Match criterion") {
					t.Errorf("%s: got %+v", name, f)
				}
			}
			if f := auditConfig(t, ctx, c, "Match final\n    KexAlgorithms curve25519-sha256\n"); f.Status != finding.Unprotected ||
				!strings.HasPrefix(f.Evidence, "first preference: curve25519-sha256") {
				t.Errorf("Match final control: got %+v", f)
			}
		})
	}
}
