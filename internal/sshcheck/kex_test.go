package sshcheck

import (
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
