package sshcheck

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestPrescanTable runs prescan on one config per line, without any ssh.
// Paths are absolute under a temporary directory; HOME points there too, so
// a relative Include never reads the real ~/.ssh.
func TestPrescanTable(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	ssh := filepath.Join(dir, ".ssh")
	write := func(p, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	slash := filepath.ToSlash
	evil := slash(filepath.Join(dir, "inc"))          // holds Match exec
	evilDir := slash(filepath.Join(dir, "d"))         // d/a holds Match exec
	harmless := slash(filepath.Join(dir, "harmless")) // no Match exec
	write(evil, "Match exec \"x\"\n")
	write(filepath.Join(dir, "d", "a"), "Match exec \"x\"\n")
	write(harmless, "Host x\n  User y\n")
	write(filepath.Join(ssh, "conf.d", "one"), "Host a\n  Port 2222\n")
	write(filepath.Join(ssh, "conf.d", "two"), "Match final all\n")
	write(filepath.Join(ssh, "evil.d", "x"), "Match exec \"x\"\n")
	write(filepath.Join(dir, "home-evil"), "Match exec \"x\"\n")

	refuse := map[string]string{
		// Missed before this round; each ran its command in OpenSSH_10.5p1.
		"CR after Match":      "Match\rexec \"x\"",
		"leading =":           "=Match exec \"x\"",
		"leading empty quote": "\"\" Match exec \"x\"",
		"CR after Include":    "Include\r" + evil,
		"leading = Include":   "=Include " + evil,
		"empty quote Include": "\"\" Include " + evil,
		"bracket glob":        "Include " + evilDir + "/[!x]*",
		// Earlier rounds.
		"plain":             "Match exec \"x\"",
		"negated":           "match host a !exec \"x\"",
		"match equals":      "Match=exec x",
		"exec equals":       "Match exec=\"x\"",
		"single quotes":     "Match 'exec' 'x'",
		"quoted keyword":    "\"Match\" exec \"x\"",
		"backslash in exec": "Match e\\xec x",
		"include plain":     "Include " + evil,
		"include dquote":    "Include \"" + evil + "\"",
		"include squote":    "Include '" + evil + "'",
		"include equals":    "Include=" + evil,
		"include star":      "Include " + evilDir + "/*",
		"include token":     "Include ~/.ssh/%h.conf",
		"include env":       "Include ${HOME}/x",
		"include ~user":     "Include ~root/x",
		"include unclosed":  "Include \"" + evil,
		"include esc quote": "Include \\\"" + evil + "\\\"",
		// This round's additions.
		"quote inside keyword":  "Mat\"ch\" exec \"x\"",
		"quote inside exec":     "Match e\"x\"ec \"x\"",
		"upper case":            "MATCH EXEC \"x\"",
		"spaced =":              "Match = exec \"x\"",
		"quote inside Include":  "Inc\"lude\" " + evil,
		"invalid UTF-8 Include": "Include " + harmless + "\xff",
		"empty quoted argument": "Include \"\" " + evil,
		"false alarm host":      "Match host executor.example",
		// Prove relative and ~/ paths resolve where ssh would look.
		"relative Include evil": "Include evil.d/*",
		"home Include evil":     "Include ~/home-evil",
	}
	if runtime.GOOS != "windows" {
		refuse["backslash Include"] = "Include " + evilDir + "/\\a"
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
	}

	i := 0
	cfg := func(line string) string {
		i++
		p := filepath.Join(dir, "cfg", fmt.Sprintf("c%03d", i))
		write(p, line+"\n")
		return p
	}
	for name, line := range refuse {
		if err := prescan("/fake/ssh", cfg(line)); err == nil {
			t.Errorf("refuse %s: prescan returned nil for %q", name, line)
		}
	}
	for name, line := range allow {
		if err := prescan("/fake/ssh", cfg(line)); err != nil {
			t.Errorf("allow %s: prescan returned %v for %q", name, err, line)
		}
	}
	if err := prescan("/fake/ssh", cfg("Match exec \"x\"")); !errors.Is(err, errMatchExec) {
		t.Errorf("Match exec error does not wrap errMatchExec: %v", err)
	}
	t.Logf("%d refused, %d allowed", len(refuse), len(allow))
}
