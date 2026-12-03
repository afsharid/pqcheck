// Package sshcheck audits the OpenSSH client's key exchange preference and
// verifies what a server negotiates.
package sshcheck

import (
	"context"
	"errors"

	"github.com/afsharid/pqcheck/internal/finding"
)

const (
	id    = "ssh.kex"
	title = "SSH key exchange preference"

	// auditHost is a reserved name (RFC 2606) that matches only Host * blocks.
	auditHost = "pqcheck.invalid"
)

// ParseKex returns the ordered key exchange list from `ssh -G` output.
func ParseKex(sshG string) []string { return ParseG(sshG).Kex }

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
	switch KindOf(kex[0]) {
	case Hybrid:
		f.Status = finding.Protected
		f.Detail = "the client prefers a hybrid post-quantum exchange; run `pqcheck verify ssh <host>` to see what a server negotiates"
		return f
	case Unlisted:
		f.Status = finding.Unknown
		f.Detail = "the first preference is not in pqcheck's key exchange table"
		return f
	}
	f.Status = finding.Unprotected
	f.Fix = "put a hybrid exchange first in the user SSH config: KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512"
	for _, k := range kex[1:] {
		if KindOf(k) == Hybrid {
			f.Detail = "a hybrid exchange (" + k + ") is available but a classical one is preferred"
			return f
		}
	}
	f.Detail = "this OpenSSH client offers no hybrid exchange; upgrade OpenSSH"
	return f
}

// Audit asks the local ssh client for its version and effective key
// exchange order. `ssh -V` and `ssh -G` resolve configuration only; they
// open no connection. The version is reported but never decides Status.
func Audit(ctx context.Context) finding.Finding {
	version, _ := Version(ctx)
	c, err := Resolve(ctx, auditHost)
	var f finding.Finding
	if err != nil {
		f = finding.Finding{ID: id, Title: title, Status: finding.Unknown, Detail: unknownDetail(err)}
	} else {
		f = Classify(c.Kex)
	}
	f.Version = version
	return f
}

func unknownDetail(err error) string {
	if errors.Is(err, errNoSSH) {
		return "no ssh client found on PATH"
	}
	return "could not read the effective SSH configuration: " + err.Error()
}
