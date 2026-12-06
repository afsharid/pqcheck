package sshcheck

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/afsharid/pqcheck/internal/finding"
)

// maxHosts bounds the named hosts audit checks and fix checks before and
// after a change.
const maxHosts = 32

// namedHostCount is "1 named host" or "<n> named hosts".
func namedHostCount(n int) string {
	if n == 1 {
		return "1 named host"
	}
	return fmt.Sprintf("%d named hosts", n)
}

// checkedHosts returns the host names whose key exchange order plan
// records and confirm checks, at most maxHosts. Negated names are kept
// first: an excluded name such as the "ad" in "Host * !ad" is exactly
// where a change for the default can leave the old order. The bound
// holds for them too.
func checkedHosts(b []byte) []string {
	checked, _, _, _ := hostScope(b)
	return checked
}

// hostScope returns the named hosts plan records and confirm checks (at
// most maxHosts, negated first), how many further literal names that
// bound leaves out, how many distinct wildcard host patterns the file
// has — on Host lines and in Match host/originalhost arguments, the
// catch-all "*" itself excluded — and how many Include lines name files
// pqcheck does not read.
func hostScope(b []byte) (checked []string, omitted, wildcards, includes int) {
	names, negated := literalHosts(b)
	if len(names) <= maxHosts {
		checked = names
	} else {
		for _, h := range names {
			if negated[h] && len(checked) < maxHosts {
				checked = append(checked, h)
			}
		}
		for _, h := range names {
			if len(checked) >= maxHosts {
				break
			}
			if !negated[h] {
				checked = append(checked, h)
			}
		}
	}
	omitted = len(names) - len(checked)
	seen := map[string]bool{}
	wild := func(p string) {
		if p == "*" {
			return
		}
		q := strings.TrimPrefix(p, "!")
		if q == "" || (!strings.ContainsAny(q, "*?!\"'\\,=") && validHost(q)) {
			return
		}
		if !seen[p] {
			seen[p] = true
			wildcards++
		}
	}
	for _, l := range splitLines(bytes.TrimPrefix(b, []byte(utf8BOM))) {
		kw, at, ok := keyword(l.text)
		if !ok {
			continue
		}
		raw := beforeComment(l.text[at:])
		switch kw {
		case "include":
			includes++
		case "host":
			for _, p := range asciiFields(raw) {
				wild(p)
			}
		case "match":
			// host/originalhost arguments, the field after the criterion
			// — the same walk literalHosts does; a Match line holding
			// '=' is refused for the whole file before hostScope runs.
			crit := asciiFields(raw)
			for i := 0; i < len(crit); i++ {
				c := strings.ToLower(strings.TrimPrefix(crit[i], "!"))
				switch c {
				case "host", "originalhost":
					if i+1 >= len(crit) {
						continue
					}
					i++
					for _, p := range strings.Split(crit[i], ",") {
						wild(p)
					}
				case "localuser", "version":
					i++
				}
			}
		}
	}
	return checked, omitted, wildcards, includes
}

// namedHostSummary is the named-host check's outcome without its output
// prefix: how many checked names stay hybrid and how many stayed
// classical, and which categories the check could not cover — Include
// files, wildcard patterns, names past the bound. scope names what was
// read ("this file" for fix, "user config" for audit). notChecked is why
// the named hosts could not be checked at all (allowlist refusal);
// then the counts are not claimed.
func namedHostSummary(scope string, checked, classical, includes, wildcards, omitted int, notChecked string) string {
	if notChecked != "" {
		return "not checked (" + notChecked + ")"
	}
	var missed []string
	if includes > 0 {
		missed = append(missed, fmt.Sprintf("hosts in %d Include line(s)", includes))
	}
	if wildcards > 0 {
		missed = append(missed, fmt.Sprintf("%d wildcard pattern(s)", wildcards))
	}
	if omitted > 0 {
		missed = append(missed, fmt.Sprintf("%d named host(s) past the %d-host limit", omitted, maxHosts))
	}
	s := fmt.Sprintf("%d hybrid, %d stayed classical", checked-classical, classical)
	if len(missed) == 0 {
		return fmt.Sprintf("%s (%s only; Include files, wildcard patterns, and hosts past %d are not checked)", s, scope, maxHosts)
	}
	return fmt.Sprintf("%s; not checked in %s: %s (Include files, wildcard patterns, and hosts past %d are not checked)", s, scope, strings.Join(missed, ", "), maxHosts)
}

// checkNamedHosts runs audit's named-host check for one client that
// audited capable or unprotected: every literal host name in the user
// config the client read — at most maxHosts — is resolved with
// `ssh -G <name>` like fix's own check, and counted hybrid or classical
// on its first preference. rep is what the audit's probe run reported
// reading: without a ConfigFile it names the user config as ssh observed
// it. defaults is the order the probes agreed on; a named host that
// resolves to it stayed classical on the default, one that differs has
// a setting of its own. The check is all-or-nothing: an unreadable file,
// a line the allowlist refuses, a host ssh -G cannot answer or an
// unlisted first preference reports Checked false and no counts.
func checkNamedHosts(ctx context.Context, c string, opts Options, rep readReport, defaults []string) *finding.NamedHosts {
	nh := &finding.NamedHosts{Checked: true, Limit: maxHosts}
	fail := func(reason string) *finding.NamedHosts {
		nh.Checked = false
		nh.NotChecked = reason
		nh.Summary = "not checked (" + reason + ")"
		return nh
	}
	userCfg := opts.ConfigFile
	if userCfg == "" {
		if len(rep.files) == 0 || !isUserConfigName(rep.files[0]) {
			nh.Summary = namedHostSummary("user config", 0, 0, 0, 0, 0, "")
			return nh
		}
		p, ok := (&scanner{sshPath: c}).localPath(rep.files[0])
		if !ok {
			return fail("ssh reports reading " + rep.files[0] + ", which pqcheck cannot map to a file")
		}
		userCfg = p
	}
	data, err := readConfig(userCfg)
	if err != nil {
		return fail("cannot read " + userCfg + ": " + err.Error())
	}
	if cerr := checkConfigLines(data); cerr != nil {
		return fail(strings.TrimPrefix(cerr.Error(), errEdit.Error()+": "))
	}
	hosts, omitted, wildcards, includes := hostScope(data)
	nh.UncheckedPastLimit = omitted
	nh.UncheckedWildcards = wildcards
	nh.UncheckedIncludes = includes
	slices.Sort(hosts)
	for _, h := range hosts {
		r, err := Resolve(ctx, c, h, opts, noCanonicalize...)
		if err != nil {
			return fail("cannot read the settings of host " + h + " with " + c + ": " + err.Error())
		}
		switch Classify(r.Kex).Status {
		case finding.Capable:
			nh.Hybrid++
		case finding.Unprotected:
			nh.StayedClassical++
			reason := "same classical order as default"
			if !slices.Equal(r.Kex, defaults) {
				reason = "has its own setting"
			}
			nh.Classical = append(nh.Classical, finding.NamedHost{
				Host: h, FirstPreference: r.Kex[0], Reason: reason})
		default:
			return fail("cannot tell the state of host " + h + ": the first preference is not in pqcheck's key exchange table")
		}
	}
	nh.Summary = namedHostSummary("user config", len(hosts), len(nh.Classical), includes, wildcards, omitted, "")
	return nh
}
