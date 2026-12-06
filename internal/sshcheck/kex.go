// Package sshcheck audits the OpenSSH client's key exchange preference and
// verifies what a server negotiates.
package sshcheck

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/afsharid/pqcheck/internal/finding"
)

const (
	id    = "ssh.kex"
	title = "SSH key exchange default"

	// Two placeholder names of different shape. A Host pattern such as
	// "*.invalid" or "*-*" in the user's config matches only one of them;
	// different orders then show the default is not one order. .invalid is
	// reserved (RFC 2606).
	placeholderA = "pqcheck.invalid"
	placeholderB = "pqcheckdefaultprobe"

	scope = "this is the default for hosts without their own settings; run `pqcheck verify ssh <host>` to prove what a host negotiates"
)

// noCanonicalize keeps `ssh -G` from looking names up in DNS
// (CanonicalizeHostname, docs/FACTS.md). audit opens no connection.
var noCanonicalize = []string{"-o", "CanonicalizeHostname=no"}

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
	f.Evidence = "first preference: " + kex[0] + "; effective order: " + strings.Join(kex, ",")
	switch KindOf(kex[0]) {
	case Hybrid:
		// A preference is a setting, not a negotiated exchange: capable.
		f.Status = finding.Capable
		f.Detail = "the client is set to offer a hybrid post-quantum exchange first; a server may still choose a classical one; " + scope
		return f
	case Unlisted:
		f.Status = finding.Unknown
		f.Detail = "the first preference is not in pqcheck's key exchange table"
		return f
	}
	f.Status = finding.Unprotected
	var hybrids []string
	for _, k := range kex {
		if KindOf(k) == Hybrid {
			hybrids = append(hybrids, k)
		}
	}
	if len(hybrids) == 0 {
		f.Detail = "this client's effective list has no hybrid exchange; check `ssh -Q kex` for one this client supports, and upgrade OpenSSH if there is none"
		return f
	}
	// Only names this client already lists: a name it does not know would
	// make ssh refuse the config.
	f.Fix = "put the hybrid exchanges first in the user SSH config: KexAlgorithms ^" + strings.Join(hybrids, ",") + sharedWarning
	f.Detail = "a hybrid exchange (" + hybrids[0] + ") is available but a classical one is preferred; " + scope
	return f
}

// sharedWarning ends every suggested KexAlgorithms line: OpenSSH refuses a
// whole config that names an algorithm it does not know (docs/FACTS.md).
const sharedWarning = "; every ssh client that reads that file must list these names, or it stops reading the config (`pqcheck fix` checks the clients it finds)"

// AuditStart returns one finding per ssh client found — the default
// audit only — plus finish, which runs the named-host check under its
// own context once the caller's other audits have run: it fills every
// capable or unprotected finding's named hosts and narrows a capable
// detail, in place, so the findings keep their place in the output.
// `ssh -V` and `ssh -G` resolve configuration only; they open no
// connection and run no command from the configuration.
func AuditStart(ctx context.Context, opts Options) ([]finding.Finding, func(context.Context)) {
	clients := opts.Clients
	if clients == nil {
		clients = Clients()
	}
	if len(clients) == 0 {
		return []finding.Finding{{ID: id, Title: title, Status: finding.Unknown, Detail: unknownDetail(errNoSSH),
			Absent: opts.Clients == nil && clientsAbsent()}}, func(context.Context) {}
	}
	fs := make([]finding.Finding, 0, len(clients))
	type slot struct {
		i        int
		c        string
		rep      readReport
		defaults []string
	}
	var named []slot
	for _, path := range clients {
		f, rep, defaults := auditDefault(ctx, path, opts)
		if f.Status == finding.Capable || f.Status == finding.Unprotected {
			named = append(named, slot{len(fs), path, rep, defaults})
		}
		fs = append(fs, f)
	}
	finish := func(namedCtx context.Context) {
		for _, s := range named {
			f := &fs[s.i]
			f.NamedHosts = checkNamedHosts(namedCtx, s.c, opts, s.rep, s.defaults)
			if f.Status == finding.Capable {
				narrowCapable(f)
			}
		}
	}
	return fs, finish
}

// Audit runs the default audit and the named-host check under ctx: it is
// AuditStart plus its finish in one call.
func Audit(ctx context.Context, opts Options) []finding.Finding {
	fs, finish := AuditStart(ctx, opts)
	finish(ctx)
	return fs
}

// auditDefault audits the client's default key exchange order: the two
// placeholder probes and the classify, without the named-host check. It
// also returns the first probe's read report and the order the probes
// agreed on, which audit's named-host check needs; fix's callers take
// the finding only, so their ssh runs stay exactly the ones fix made
// before audit learned the named-host check.
func auditDefault(ctx context.Context, path string, opts Options) (finding.Finding, readReport, []string) {
	version, _ := Version(ctx, path)
	opts.probes = []string{placeholderA, placeholderB}
	f, rep, defaults := func() (finding.Finding, readReport, []string) {
		a, rep, err := resolveReport(ctx, path, placeholderA, opts, noCanonicalize...)
		if err != nil {
			return finding.Finding{ID: id, Title: title, Status: finding.Unknown, Detail: unknownDetail(err)}, rep, nil
		}
		b, err := Resolve(ctx, path, placeholderB, opts, noCanonicalize...)
		if err != nil {
			return finding.Finding{ID: id, Title: title, Status: finding.Unknown, Detail: unknownDetail(err)}, rep, nil
		}
		if !slices.Equal(a.Kex, b.Kex) {
			return finding.Finding{ID: id, Title: title, Status: finding.Unknown,
				Detail: "your config gives " + placeholderA + " and " + placeholderB +
					" different key exchange orders, so there is no single default to report; run `pqcheck verify ssh <host>` for each host you use"}, rep, nil
		}
		return Classify(a.Kex), rep, a.Kex
	}()
	f.Client = path
	f.Version = version
	return f, rep, defaults
}

// narrowCapable narrows a capable finding's sentence by what its named-
// host check found: the capable sentence claims the default only, and
// named hosts narrow it when they stayed classical or could not be
// checked, or when part of the config went unchecked.
func narrowCapable(f *finding.Finding) {
	nh := f.NamedHosts
	switch {
	case !nh.Checked:
		f.Detail = capablePrefix + ", while named hosts in the user config were not checked" + capableSuffix
	case nh.StayedClassical > 0:
		f.Detail = capablePrefix + ", while " + namedHostCount(nh.StayedClassical) +
			" in the user config stayed classical" + capableSuffix
	case nh.UncheckedIncludes > 0 || nh.UncheckedWildcards > 0 || nh.UncheckedPastLimit > 0:
		f.Detail = capablePrefix + ", while some entries in the user config were not checked" + capableSuffix
	}
}

const (
	capablePrefix = "the client's default for hosts without their own settings is set to offer a hybrid post-quantum exchange first"
	capableSuffix = "; a server may still choose a classical one; run `pqcheck verify ssh <host>` to prove what a host negotiates"
)

func unknownDetail(err error) string {
	if errors.Is(err, errNoSSH) {
		return errNoSSH.Error()
	}
	if errors.Is(err, errMatchExec) || errors.Is(err, errProbeMatch) || errors.Is(err, errMatchCriterion) || errors.Is(err, errInclude) || errors.Is(err, errCoverage) {
		return err.Error()
	}
	return "could not read the effective SSH configuration: " + err.Error()
}
