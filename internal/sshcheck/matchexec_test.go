package sshcheck

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
		body := strings.NewReplacer("{inc}", inc, "{dir}", sub).Replace(tmpl) + "\n"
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
				if msg := fmt.Sprintf("control %s: marker created=%v (err %v, output %.200q)", name, ran, err, out); !ran && !lax {
					t.Error(msg)
				} else {
					t.Log(msg)
				}
				// Strict on every system: a spelling this client runs must be
				// refused by the prescan itself, so no other guard is needed.
				if ran {
					if perr := prescan(c, cfg); perr == nil {
						t.Errorf("%s: %s runs this spelling, but prescan returned nil", name, c)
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
