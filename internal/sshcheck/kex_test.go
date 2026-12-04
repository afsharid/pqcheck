package sshcheck

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/afsharid/pqcheck/internal/finding"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		name string
		sshG string
		want finding.Status
	}{
		{
			// Observed on macOS 27.2.1: /etc/ssh/crypto/apple.conf prepends P-256.
			name: "apple default puts classical first",
			sshG: "user x\nkexalgorithms ecdh-sha2-nistp256,mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256\n",
			want: finding.Unprotected,
		},
		{
			// Observed with `ssh -F /dev/null -G` on OpenSSH 10.5.
			name: "openssh 10 default puts hybrid first",
			sshG: "kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256\n",
			want: finding.Capable,
		},
		{
			name: "old client offers no hybrid",
			sshG: "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n",
			want: finding.Unprotected,
		},
		{
			name: "no kex line",
			sshG: "user x\nhostname y\n",
			want: finding.Unknown,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Classify(ParseKex(c.sshG))
			if got.Status != c.want {
				t.Fatalf("status = %q, want %q (finding: %+v)", got.Status, c.want, got)
			}
			if got.Status == finding.Capable && got.Evidence == "" {
				t.Fatal("capable finding carries no evidence")
			}
		})
	}
}

func TestParseGCRLF(t *testing.T) {
	c := ParseG("hostname github.com\r\nport 22\r\nkexalgorithms ecdh-sha2-nistp256,mlkem768x25519-sha256\r\nproxycommand none\r\n")
	if c.Hostname != "github.com" || c.Port != "22" || c.Proxy != "" {
		t.Fatalf("got %+v", c)
	}
	if len(c.Kex) != 2 || c.Kex[1] != "mlkem768x25519-sha256" {
		t.Fatalf("kex = %q", c.Kex)
	}
	if p := ParseG("proxyjump bastion\n").Proxy; p != "proxyjump bastion" {
		t.Fatalf("proxy = %q", p)
	}
}

func TestClassifyUnlistedFirst(t *testing.T) {
	if got := Classify([]string{"future-kex@example.com", "mlkem768x25519-sha256"}); got.Status != finding.Unknown {
		t.Fatalf("status = %q, want unknown", got.Status)
	}
}

// releaseLines are the two forms of ssh's -v release line: OpenSSH 10.0
// and later, and 8.9 to 9.9 (docs/FACTS.md).
var releaseLines = map[string]string{
	"debug1": "debug1: OpenSSH_10.0p2 Debian-7+deb13u4, OpenSSL 3.5.9 29 Sep 2026\n",
	"plain":  "OpenSSH_9.2p1 Debian-2+deb12u10, OpenSSL 3.0.22 25 Aug 2026\n",
}

// fakeRelease is the release line fakeSSH writes; tests may switch it.
var fakeRelease = releaseLines["debug1"]

// fakeSSH replaces the ssh runner for one test. For a -G run whose fn
// returns no stderr, it writes what real `ssh -v` logs: fakeRelease and
// the -F file, when one is given and exists. fakeSSHRaw leaves stderr alone.
func fakeSSH(t *testing.T, fn func(args ...string) (stdout, stderr string, err error)) {
	t.Helper()
	fakeSSHRaw(t, func(args ...string) (string, string, error) {
		o, e, err := fn(args...)
		if e == "" && err == nil && slices.Contains(args, "-G") {
			e = fakeRelease
			if i := slices.Index(args, "-F"); i >= 0 && exists(args[i+1]) {
				e += readPrefix + args[i+1] + "\n"
			}
		}
		return o, e, err
	})
}

func fakeSSHRaw(t *testing.T, fn func(args ...string) (stdout, stderr string, err error)) {
	t.Helper()
	old := runSSH
	runSSH = func(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
		// README says pqcheck runs ssh only with -V, -Q kex and -G.
		if !slices.Contains(args, "-V") && !slices.Contains(args, "-G") &&
			!(slices.Contains(args, "-Q") && slices.Contains(args, "kex")) {
			t.Errorf("pqcheck ran ssh %q, with none of -V, -Q kex and -G", args)
		}
		o, e, err := fn(args...)
		return []byte(o), []byte(e), err
	}
	t.Cleanup(func() { runSSH = old })
}

// one fake client, an empty config file so the prescan reads nothing real.
func fakeOpts(t *testing.T) Options {
	cfg := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(cfg, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return Options{Clients: []string{"/fake/ssh"}, ConfigFile: cfg}
}

func TestAuditReportsVersionAndClientWithoutDecidingStatus(t *testing.T) {
	fakeSSH(t, func(args ...string) (string, string, error) {
		if args[0] == "-V" {
			return "", "OpenSSH_10.5p1, LibreSSL 3.3.6\n", nil
		}
		return "kexalgorithms ecdh-sha2-nistp256,mlkem768x25519-sha256\n", "", nil
	})
	fs := Audit(context.Background(), fakeOpts(t))
	if len(fs) != 1 {
		t.Fatalf("got %d findings", len(fs))
	}
	f := fs[0]
	if f.Version != "OpenSSH_10.5p1, LibreSSL 3.3.6" || f.Client != "/fake/ssh" || f.Status != finding.Unprotected {
		t.Fatalf("got %+v", f)
	}
	if !strings.Contains(f.Detail, "hosts without their own settings") {
		t.Fatalf("detail does not narrow the claim: %q", f.Detail)
	}
}

func TestAuditOneFindingPerClient(t *testing.T) {
	fakeSSH(t, func(args ...string) (string, string, error) {
		return "kexalgorithms mlkem768x25519-sha256\n", "", nil
	})
	opts := fakeOpts(t)
	opts.Clients = []string{"/a/ssh", "/b/ssh"}
	fs := Audit(context.Background(), opts)
	if len(fs) != 2 || fs[0].Client != "/a/ssh" || fs[1].Client != "/b/ssh" {
		t.Fatalf("got %+v", fs)
	}
}

func TestAuditDisablesCanonicalization(t *testing.T) {
	fakeSSH(t, func(args ...string) (string, string, error) {
		if args[0] != "-V" && !strings.Contains(strings.Join(args, " "), "-o CanonicalizeHostname=no") {
			t.Errorf("ssh -G without CanonicalizeHostname=no: %q", args)
		}
		return "kexalgorithms mlkem768x25519-sha256\n", "", nil
	})
	Audit(context.Background(), fakeOpts(t))
}

// A "Host *.invalid" block changes the order for one placeholder only.
func TestAuditPlaceholdersDisagree(t *testing.T) {
	fakeSSH(t, func(args ...string) (string, string, error) {
		if args[len(args)-1] == placeholderA {
			return "kexalgorithms mlkem768x25519-sha256\n", "", nil
		}
		return "kexalgorithms curve25519-sha256\n", "", nil
	})
	if f := Audit(context.Background(), fakeOpts(t))[0]; f.Status != finding.Unknown {
		t.Fatalf("got %+v", f)
	}
}

func TestAuditUnknownWithoutSSH(t *testing.T) {
	fs := Audit(context.Background(), Options{Clients: []string{}})
	if len(fs) != 1 || fs[0].Status != finding.Unknown {
		t.Fatalf("got %+v", fs)
	}
}

func TestAuditUnknownOnFailureOrGarbage(t *testing.T) {
	for _, out := range []struct {
		o   string
		err error
	}{{"", errors.New("exit status 255")}, {"garbage\n", nil}, {"", errMatchExec}} {
		fakeSSH(t, func(...string) (string, string, error) { return out.o, "", out.err })
		if f := Audit(context.Background(), fakeOpts(t))[0]; f.Status != finding.Unknown {
			t.Fatalf("output %q err %v: got %+v", out.o, out.err, f)
		}
	}
}

func TestPrescanFindsMatchExec(t *testing.T) {
	dir := t.TempDir()
	inc := filepath.Join(dir, "inc.d")
	if err := os.Mkdir(inc, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	clean := filepath.Join(dir, "clean")
	write(clean, "Host *\n  KexAlgorithms curve25519-sha256 # exec in a comment\n# Match exec \"x\"\n")
	if err := prescan("/fake/ssh", clean); err != nil {
		t.Fatalf("clean config: %v", err)
	}
	// Fedora and RHEL /etc/ssh/ssh_config.d/50-redhat.conf (docs/FACTS.md):
	// "Match final all" is not exec and must not give unknown.
	policy := filepath.Join(dir, "policy.config")
	write(policy, "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n")
	redhat := filepath.Join(dir, "50-redhat.conf")
	write(redhat, "Match final all\n\t# Follow system-wide Crypto Policy, if defined:\n\tInclude "+filepath.ToSlash(policy)+"\n")
	if err := prescan("/fake/ssh", redhat); err != nil {
		t.Fatalf("Match final all: %v", err)
	}
	write(filepath.Join(inc, "a.conf"), "Host x\n  Match all exec \"y\"\n")
	for name, body := range map[string]string{
		"plain":          "Match exec \"touch x\"\n",
		"negated":        "match host a !exec \"x\"\n",
		"equals":         "Match=exec x\n",
		"exec equals":    "Match exec=\"touch x\"\n",
		"single quotes":  "Match 'exec' 'touch x'\n",
		"quoted keyword": "\"Match\" exec \"x\"\n",
		"backslash":      "Match e\\xec x\n",
		"include":        "Include " + filepath.ToSlash(filepath.Join(inc, "*.conf")) + "\n",
		"include dquote": "Include \"" + filepath.ToSlash(filepath.Join(inc, "a.conf")) + "\"\n",
		"include squote": "Include '" + filepath.ToSlash(filepath.Join(inc, "a.conf")) + "'\n",
		"include equals": "Include=" + filepath.ToSlash(filepath.Join(inc, "a.conf")) + "\n",
	} {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "-"))
		write(p, body)
		if err := prescan("/fake/ssh", p); !errors.Is(err, errMatchExec) {
			t.Errorf("%s: err = %v, want errMatchExec", name, err)
		}
	}
	// An Include pqcheck cannot resolve is an error, so the result is unknown.
	bad := map[string]string{
		"token":         "Include ~/.ssh/%h.conf\n",
		"env":           "Include ${HOME}/x\n",
		"tilde user":    "Include ~root/x\n",
		"unclosed":      "Include \"/tmp/x\n",
		"escaped quote": "Include \\\"/tmp/x\\\"\n",
	}
	if runtime.GOOS != "windows" {
		bad["backslash"] = "Include /tmp/a\\ b\n"
	}
	for name, body := range bad {
		p := filepath.Join(dir, "bad-"+strings.ReplaceAll(name, " ", "-"))
		write(p, body)
		if err := prescan("/fake/ssh", p); err == nil || errors.Is(err, errMatchExec) {
			t.Errorf("%s: err = %v, want an unresolvable-Include error", name, err)
		}
	}
	// A host pattern containing "exec" is a false alarm pqcheck accepts.
	fa := filepath.Join(dir, "false-alarm")
	write(fa, "Match host executor.example\n")
	if err := prescan("/fake/ssh", fa); !errors.Is(err, errMatchExec) {
		t.Errorf("false alarm: err = %v", err)
	}
}

func TestPrescanUnreadableFile(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX permissions and a non-root user")
	}
	dir := t.TempDir()
	locked := filepath.Join(dir, "locked")
	if err := os.WriteFile(locked, []byte("Host *\n"), 0o000); err != nil {
		t.Fatal(err)
	}
	main := filepath.Join(dir, "config")
	if err := os.WriteFile(main, []byte("Include "+locked+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := prescan("/fake/ssh", main); err == nil {
		t.Fatal("unreadable Include: no error")
	}
	fakeSSH(t, func(args ...string) (string, string, error) {
		if args[0] != "-V" {
			t.Fatalf("ssh %q ran despite an unreadable config", args)
		}
		return "", "OpenSSH_test\n", nil
	})
	if f := Audit(context.Background(), Options{Clients: []string{"/fake/ssh"}, ConfigFile: main})[0]; f.Status != finding.Unknown {
		t.Fatalf("got %+v", f)
	}
}

// Every name the audit treats as a verdict must sit in the one table.
func TestTableCoversKnownClientNames(t *testing.T) {
	// `ssh -Q kex` on OpenSSH 10.5p1, macOS, 2026-12-03 (docs/FACTS.md).
	for _, n := range []string{
		"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group14-sha256",
		"diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group-exchange-sha1",
		"diffie-hellman-group-exchange-sha256", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"mlkem768nistp256-sha256", "curve25519-sha256", "curve25519-sha256@libssh.org", "sntrup761x25519-sha512",
		"sntrup761x25519-sha512@openssh.com", "mlkem768x25519-sha256",
	} {
		if KindOf(n) == Unlisted {
			t.Errorf("%s is not in kexTable", n)
		}
	}
}

func TestClassifyEvidenceAndFix(t *testing.T) {
	cases := []struct {
		kex           []string
		evidence, fix string
		status        finding.Status
	}{
		{
			// This Mac's default (docs/FACTS.md).
			[]string{"ecdh-sha2-nistp256", "mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"},
			"first preference: ecdh-sha2-nistp256; effective order: ecdh-sha2-nistp256,mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
			"put the hybrid exchanges first in the user SSH config: KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com" + sharedWarning,
			finding.Unprotected,
		},
		{
			// An older client that lists only sntrup.
			[]string{"curve25519-sha256", "sntrup761x25519-sha512@openssh.com"},
			"first preference: curve25519-sha256; effective order: curve25519-sha256,sntrup761x25519-sha512@openssh.com",
			"put the hybrid exchanges first in the user SSH config: KexAlgorithms ^sntrup761x25519-sha512@openssh.com" + sharedWarning,
			finding.Unprotected,
		},
		{
			// Win32-OpenSSH before v10.0.0.0: no hybrid, so no KexAlgorithms line.
			[]string{"curve25519-sha256", "ecdh-sha2-nistp256"},
			"first preference: curve25519-sha256; effective order: curve25519-sha256,ecdh-sha2-nistp256",
			"",
			finding.Unprotected,
		},
		{
			[]string{"mlkem768x25519-sha256", "curve25519-sha256"},
			"first preference: mlkem768x25519-sha256; effective order: mlkem768x25519-sha256,curve25519-sha256",
			"",
			finding.Capable,
		},
	}
	for _, c := range cases {
		f := Classify(c.kex)
		if f.Status != c.status || f.Evidence != c.evidence || f.Fix != c.fix {
			t.Errorf("Classify(%q)\n got %q / %q / %q\nwant %q / %q / %q", c.kex, f.Status, f.Evidence, f.Fix, c.status, c.evidence, c.fix)
		}
		if c.fix == "" && c.status == finding.Unprotected && !strings.Contains(f.Detail, "effective list has no hybrid") {
			t.Errorf("no-hybrid detail = %q", f.Detail)
		}
	}
}
