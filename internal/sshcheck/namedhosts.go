package sshcheck

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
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
// read: "this file" for fix, "user config" for audit, which names the
// system configs the check does not look at as well. notChecked is why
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
	cover := fmt.Sprintf("Include files, wildcard patterns, and hosts past %d are not checked", maxHosts)
	if scope == "user config" {
		cover = "system configs, " + cover
	}
	s := fmt.Sprintf("%d hybrid, %d stayed classical", checked-classical, classical)
	if len(missed) == 0 {
		return fmt.Sprintf("%s (%s only; %s)", s, scope, cover)
	}
	return fmt.Sprintf("%s; not checked in %s: %s (%s)", s, scope, strings.Join(missed, ", "), cover)
}

// namedScan is what inspectNamedHosts observed: the checked host names
// (sorted, at most maxHosts, negated first), each one's effective key
// exchange order per client, how many hosts were fully resolved, and
// the categories the check could not cover. notChecked is why the
// names could not be checked at all — the allowlist refusal.
type namedScan struct {
	hosts      []string
	orders     map[string]map[string][]string // host -> client -> kex order
	completed  int
	omitted    int
	wildcards  int
	includes   int
	notChecked string
}

// inspectNamedHosts is the named-host scan audit and fix share: the line
// allowlist on data, the names hostScope selects (sorted, at most
// maxHosts, negated first) and one `ssh -G <name>` per name per client,
// each resolved with the same options fix resolves it with. A name
// ssh -G cannot answer fails the whole scan with the message fix and
// audit print — and so does a deadline, as an error: fix refuses on it
// as it always did, audit reports the hosts unchecked with the count
// completed holds.
func inspectNamedHosts(ctx context.Context, clients []string, data []byte, configFile string) (namedScan, error) {
	var s namedScan
	if cerr := checkConfigLines(data); cerr != nil {
		s.notChecked = strings.TrimPrefix(cerr.Error(), errEdit.Error()+": ")
		return s, nil
	}
	s.hosts, s.omitted, s.wildcards, s.includes = hostScope(data)
	slices.Sort(s.hosts)
	s.orders = map[string]map[string][]string{}
	for i, h := range s.hosts {
		// A deadline mid-scan is a timeout, not a resolve failure:
		// exec.CommandContext kills ssh and reports signal: killed or
		// an exit status, so the deadline must be asked of the context,
		// not of the error. i hosts are done; the K of "timed out
		// after K of N hosts" is completed, i.
		s.completed = i
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			if len(clients) == 0 {
				return s, ctx.Err()
			}
			return s, fmt.Errorf("cannot read the settings of host %s with %s: %w", h, clients[0], ctx.Err())
		}
		s.orders[h] = map[string][]string{}
		for _, c := range clients {
			r, err := Resolve(ctx, c, h, Options{ConfigFile: configFile}, noCanonicalize...)
			if err != nil {
				return s, fmt.Errorf("cannot read the settings of host %s with %s: %w", h, c, err)
			}
			s.orders[h][c] = r.Kex
		}
		s.completed = i + 1
	}
	return s, nil
}

// checkNamedHosts runs audit's named-host check for one client that
// audited capable or unprotected: the user config the client read is
// scanned and resolved the same way fix's own check does
// (inspectNamedHosts), and counted hybrid or classical on its first
// preference. rep is what the audit's probe run reported reading:
// without a ConfigFile it names the user config as ssh observed it.
// defaults is the order the probes agreed on; a named host that
// resolves to it stayed classical on the default, one that differs has
// a setting of its own. The check is all-or-nothing: an unreadable
// observed file, a line the allowlist refuses, a host ssh -G cannot
// answer or an unlisted first preference reports Checked false and no
// counts. A ConfigFile that is not there counts as no user config, the
// same answer fix gives a missing file.
func checkNamedHosts(ctx context.Context, c string, opts Options, rep readReport, defaults []string) *finding.NamedHosts {
	nh := &finding.NamedHosts{Checked: true, Limit: maxHosts}
	// fail reports the named hosts unchecked with a clean value: no
	// counts and no classical list survive a check that did not run to
	// the end, so text and JSON can never show a partial result.
	fail := func(reason string) *finding.NamedHosts {
		return &finding.NamedHosts{
			Checked:    false,
			NotChecked: reason,
			Summary:    "not checked (" + reason + ")",
		}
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
		if opts.ConfigFile != "" && errors.Is(err, os.ErrNotExist) {
			nh.Summary = namedHostSummary("user config", 0, 0, 0, 0, 0, "")
			return nh
		}
		return fail("cannot read " + userCfg + ": " + err.Error())
	}
	scan, err := inspectNamedHosts(ctx, []string{c}, data, opts.ConfigFile)
	if err != nil {
		// A deadline is the named-host budget, not a broken host: the
		// summary says how far the check got, fix refuses on the error.
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fail(fmt.Sprintf("timed out after %d of %d hosts", scan.completed, len(scan.hosts)))
		}
		return fail(err.Error())
	}
	if scan.notChecked != "" {
		return fail(scan.notChecked)
	}
	nh.UncheckedPastLimit = scan.omitted
	nh.UncheckedWildcards = scan.wildcards
	nh.UncheckedIncludes = scan.includes
	for _, h := range scan.hosts {
		kex := scan.orders[h][c]
		switch Classify(kex).Status {
		case finding.Capable:
			nh.Hybrid++
		case finding.Unprotected:
			nh.StayedClassical++
			reason := "same classical order as default"
			if !slices.Equal(kex, defaults) {
				reason = "has its own setting"
			}
			nh.Classical = append(nh.Classical, finding.NamedHost{
				Host: h, FirstPreference: kex[0], Reason: reason})
		default:
			return fail("cannot tell the state of host " + h + ": the first preference is not in pqcheck's key exchange table")
		}
	}
	nh.Summary = namedHostSummary("user config", len(scan.hosts), len(nh.Classical), scan.includes, scan.wildcards, scan.omitted, "")
	return nh
}
