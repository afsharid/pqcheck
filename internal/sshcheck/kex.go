// Package sshcheck audits the OpenSSH client's key exchange preference.
package sshcheck

import (
	"context"
	"os/exec"
	"strings"

	"github.com/afsharid/pqcheck/internal/finding"
)

const (
	id    = "ssh.kex"
	title = "SSH key exchange preference"
)

// hybridKex lists the OpenSSH key exchange names that combine a classical
// exchange with a post-quantum KEM. Source: docs/FACTS.md.
var hybridKex = map[string]bool{
	"mlkem768x25519-sha256":              true,
	"mlkem768nistp256-sha256":            true,
	"mlkem1024nistp384-sha384":           true,
	"sntrup761x25519-sha512":             true,
	"sntrup761x25519-sha512@openssh.com": true,
}

// ParseKex returns the ordered key exchange list from `ssh -G` output.
func ParseKex(sshG string) []string {
	for _, line := range strings.Split(sshG, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), " ")
		if ok && strings.EqualFold(key, "kexalgorithms") {
			return strings.Split(strings.TrimSpace(value), ",")
		}
	}
	return nil
}

// Classify judges an ordered key exchange list. The client's first entry
// decides: SSH picks the first client algorithm the server also supports,
// so a hybrid entry behind a classical one loses against most servers.
func Classify(kex []string) finding.Finding {
	f := finding.Finding{ID: id, Title: title}
	if len(kex) == 0 {
		f.Status = finding.Unknown
		f.Detail = "no kexalgorithms line in `ssh -G` output"
		return f
	}
	f.Evidence = "first preference: " + kex[0]
	if hybridKex[kex[0]] {
		f.Status = finding.Protected
		f.Detail = "the client prefers a hybrid post-quantum exchange; run `pqcheck verify` to see what a server negotiates"
		return f
	}
	f.Status = finding.Unprotected
	f.Fix = "put a hybrid exchange first in the user SSH config: KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512"
	for _, k := range kex[1:] {
		if hybridKex[k] {
			f.Detail = "a hybrid exchange (" + k + ") is available but a classical one is preferred"
			return f
		}
	}
	f.Detail = "this OpenSSH client offers no hybrid exchange; upgrade OpenSSH"
	return f
}

// Audit asks the local ssh client for its effective configuration.
// `ssh -G` resolves configuration only; it opens no connection.
func Audit(ctx context.Context) finding.Finding {
	out, err := exec.CommandContext(ctx, "ssh", "-G", "pqcheck.invalid").Output()
	if err != nil {
		return finding.Finding{
			ID: id, Title: title, Status: finding.Unknown,
			Detail: "could not run `ssh -G`: " + err.Error(),
		}
	}
	return Classify(ParseKex(string(out)))
}
