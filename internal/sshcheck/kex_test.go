package sshcheck

import (
	"context"
	"errors"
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
			want: finding.Protected,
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
			if got.Status == finding.Protected && got.Evidence == "" {
				t.Fatal("protected finding carries no evidence")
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

// fakeSSH replaces the ssh runner for one test.
func fakeSSH(t *testing.T, fn func(args ...string) (stdout, stderr string, err error)) {
	t.Helper()
	old := runSSH
	runSSH = func(_ context.Context, args ...string) ([]byte, []byte, error) {
		o, e, err := fn(args...)
		return []byte(o), []byte(e), err
	}
	t.Cleanup(func() { runSSH = old })
}

func TestAuditReportsVersionWithoutDecidingStatus(t *testing.T) {
	fakeSSH(t, func(args ...string) (string, string, error) {
		if args[0] == "-V" {
			return "", "OpenSSH_10.5p1, LibreSSL 3.3.6\n", nil
		}
		return "kexalgorithms ecdh-sha2-nistp256,mlkem768x25519-sha256\n", "", nil
	})
	f := Audit(context.Background())
	if f.Version != "OpenSSH_10.5p1, LibreSSL 3.3.6" || f.Status != finding.Unprotected {
		t.Fatalf("got %+v", f)
	}
}

func TestAuditUnknownWithoutSSH(t *testing.T) {
	fakeSSH(t, func(...string) (string, string, error) { return "", "", errNoSSH })
	f := Audit(context.Background())
	if f.Status != finding.Unknown || f.Version != "" {
		t.Fatalf("got %+v", f)
	}
}

func TestAuditUnknownOnFailureOrGarbage(t *testing.T) {
	for _, out := range []struct {
		o   string
		err error
	}{{"", errors.New("exit status 255")}, {"garbage\n", nil}} {
		fakeSSH(t, func(...string) (string, string, error) { return out.o, "", out.err })
		if f := Audit(context.Background()); f.Status != finding.Unknown {
			t.Fatalf("output %q err %v: got %+v", out.o, out.err, f)
		}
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
