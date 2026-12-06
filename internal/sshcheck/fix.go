package sshcheck

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/report"
)

// Exit codes of fix. 0, 1 and 2 keep their meaning from audit and verify.
const (
	FixExitOK      = 0 // nothing left to change, every change written and confirmed, or the undo done
	FixExitNotDone = 1 // some config has no automatic change, a change was refused or rolled back, or no undo was possible
	FixExitUsage   = 2 // usage error, or output that could not be written (cmd/pqcheck)
	FixExitFileOp  = 3 // a file operation failed part way; the message names the file
)

// maxHosts bounds the named hosts Fixer checks before and after a change.
const maxHosts = 32

// Fixer plans, applies and undoes the SSH change: putting the hybrid key
// exchanges first in the user config every found client reads.
type Fixer struct {
	// Clients replaces Clients(). Tests use it.
	Clients []string
	// SSH limits the change to the user config this client reads. Every
	// other found client that reads the same file still counts.
	SSH string
	// ConfigFile is passed to ssh as -F and is then the target for every
	// client. Tests use it; it must be <dir>/.ssh/config.
	ConfigFile string
	// Out receives the report.
	Out io.Writer
	// Now stamps backups. Nil means time.Now.
	Now func() time.Time
}

// FixState is what a plan says about one user config.
type FixState int

const (
	FixNothing FixState = iota // every client that reads it is capable
	FixPlanned                 // a change is planned
	FixRefused                 // no automatic change; Reason says why
)

// FixPlan is the planned change of one user config file.
type FixPlan struct {
	Target  string
	How     HowFound
	Clients []string
	Before  []finding.Finding
	State   FixState
	Reason  string
	Hybrids []string
	Order   string // where the hybrids' order comes from
	Change  string // one-line description
	Home    string // set when the home is not the account's: what it is and where it comes from
	Diff    string

	exists   bool
	old, new []byte
	mode     os.FileMode
	defaults map[string][]string            // client -> default order before
	hosts    map[string]map[string][]string // client -> named host -> order before

	scopeChecked    int              // named hosts checked on the plan or the no-change path
	classicalHosts  []namedClassical // checked hosts that stay classical on settings of their own
	scopeOmitted    int              // literal names past the maxHosts bound, not checked
	scopeWildcards  int              // distinct wildcard host patterns no literal-name check covers
	scopeIncludes   int              // Include lines naming files pqcheck does not read
	scopeNotChecked string           // why the file's named hosts could not be checked (allowlist refusal)
}

// namedClassical is a checked named host whose first preference stays
// classical because the host has settings of its own: host names the
// host, first its first key exchange preference.
type namedClassical struct {
	host, first string
}

// namedHostCount is "1 named host" or "<n> named hosts".
func namedHostCount(n int) string {
	if n == 1 {
		return "1 named host"
	}
	return fmt.Sprintf("%d named hosts", n)
}

func (fx Fixer) now() time.Time {
	if fx.Now != nil {
		return fx.Now()
	}
	return time.Now()
}

func (fx Fixer) opts() Options { return Options{ConfigFile: fx.ConfigFile} }

type target struct {
	path    string
	how     HowFound
	clients []string
	err     error
}

// samePath reports whether a and b name the same file. Two names of files
// that do not exist are the same when their nearest existing ancestors are
// the same directory (os.SameFile) and the parts below them are equal
// (case-insensitive on Windows). A name with a ".." element is compared
// by stat only, so the answer is the system's: POSIX resolves ".." after
// following any symlink before it, which filepath.Clean does not; Windows
// removes ".." and the element before it as text before it opens the path
// (docs/FACTS.md), so there <home>\work\..\.ssh\config is
// <home>\.ssh\config even when work is a link.
func samePath(a, b string) bool {
	if hasDotDot(a) || hasDotDot(b) {
		fa, err1 := os.Stat(a)
		fb, err2 := os.Stat(b)
		return err1 == nil && err2 == nil && os.SameFile(fa, fb)
	}
	if eqPath(filepath.Clean(a), filepath.Clean(b)) {
		return true
	}
	fa, err1 := os.Stat(a)
	fb, err2 := os.Stat(b)
	if err1 == nil && err2 == nil {
		return os.SameFile(fa, fb)
	}
	if !errors.Is(err1, os.ErrNotExist) || !errors.Is(err2, os.ErrNotExist) {
		return false
	}
	da, ra, ok1 := existingAncestor(a)
	db, rb, ok2 := existingAncestor(b)
	return ok1 && ok2 && eqPath(ra, rb) && os.SameFile(da, db)
}

func hasDotDot(p string) bool {
	return slices.Contains(strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == filepath.Separator }), "..")
}

func eqPath(a, b string) bool {
	if scanGOOS == "windows" {
		return strings.EqualFold(filepath.ToSlash(a), filepath.ToSlash(b))
	}
	return a == b
}

// existingAncestor climbs from p to the nearest ancestor that exists and
// returns it with the part of p below it.
func existingAncestor(p string) (os.FileInfo, string, bool) {
	p, err := filepath.Abs(p)
	if err != nil {
		return nil, "", false
	}
	var rest []string
	for {
		fi, err := os.Stat(p)
		if err == nil {
			slices.Reverse(rest)
			return fi, filepath.Join(rest...), true
		}
		parent := filepath.Dir(p)
		if !errors.Is(err, os.ErrNotExist) || parent == p {
			return nil, "", false
		}
		rest = append(rest, filepath.Base(p))
		p = parent
	}
}

// targets finds the user config of every client and groups the clients
// that read the same file. It returns every client's target; --ssh is
// applied by Plan.
func (fx Fixer) targets(ctx context.Context) ([]target, []string, error) {
	clients := fx.Clients
	if clients == nil {
		clients = Clients()
	}
	if fx.SSH != "" && !slices.ContainsFunc(clients, func(c string) bool { return samePath(c, fx.SSH) }) {
		if !isExecutable(fx.SSH) {
			return nil, nil, fmt.Errorf("%s is not an executable file", fx.SSH)
		}
		clients = append(slices.Clone(clients), fx.SSH)
	}
	if len(clients) == 0 {
		return nil, nil, errNoSSH
	}
	var out []target
	for _, c := range clients {
		var u UserConfigPath
		var err error
		if fx.ConfigFile != "" {
			u = UserConfigPath{Path: fx.ConfigFile, How: Observed}
		} else {
			u, err = UserConfig(ctx, c)
		}
		if err != nil {
			out = append(out, target{clients: []string{c}, err: err})
			continue
		}
		i := slices.IndexFunc(out, func(t target) bool { return t.err == nil && samePath(t.path, u.Path) })
		if i < 0 {
			out = append(out, target{path: u.Path, how: u.How, clients: []string{c}})
		} else {
			out[i].clients = append(out[i].clients, c)
			if u.How == Observed {
				out[i].how = Observed
			}
		}
	}
	return out, clients, nil
}

// Plan audits every client and plans one change per user config. It reads
// files and runs ssh -V, -Q and -G only; it writes nothing. When pqcheck
// cannot tell the user config of some client, it plans no change at all,
// with or without --ssh: that client may read one of the files.
func (fx Fixer) Plan(ctx context.Context) ([]FixPlan, error) {
	ts, clients, err := fx.targets(ctx)
	if err != nil {
		return nil, err
	}
	var broken []string
	for _, t := range ts {
		if t.err != nil {
			broken = append(broken, fmt.Sprintf("%s (%v)", t.clients[0], t.err))
		}
	}
	if fx.SSH != "" {
		ts = slices.DeleteFunc(ts, func(t target) bool {
			return !slices.ContainsFunc(t.clients, func(c string) bool { return samePath(c, fx.SSH) })
		})
	}
	var out []FixPlan
	if len(broken) > 0 {
		reason := "pqcheck changes no file while it cannot tell which user config every client reads: " + strings.Join(broken, "; ")
		if line := manualLine(ctx, clients); line != "" {
			reason += "; the line to put first by hand, where it applies to hosts without their own settings: " + line
		}
		for _, t := range ts {
			out = append(out, FixPlan{Target: t.path, How: t.how, Clients: t.clients, State: FixRefused, Reason: reason})
		}
		return out, nil
	}
	for _, t := range ts {
		out = append(out, fx.plan(ctx, t))
	}
	return out, nil
}

// manualLine is the KexAlgorithms line with the hybrids every client
// lists, in pqcheck's table order, or "" when that cannot be told.
func manualLine(ctx context.Context, clients []string) string {
	var common []string
	for i, c := range clients {
		hy, err := clientHybrids(ctx, c)
		if err != nil {
			return ""
		}
		if i == 0 {
			common = hy
		} else {
			common = slices.DeleteFunc(common, func(n string) bool { return !slices.Contains(hy, n) })
		}
	}
	if len(common) == 0 {
		return ""
	}
	return kexLine(hybridOrder(common, nil))
}

func (fx Fixer) plan(ctx context.Context, t target) FixPlan {
	p := FixPlan{Target: t.path, How: t.how, Clients: t.clients, State: FixRefused}
	if t.err != nil {
		p.Reason = t.err.Error()
		return p
	}
	p.Home = fx.homeNote(t)
	opts := fx.opts()
	capable := 0
	first := ""
	for _, c := range t.clients {
		f := auditClient(ctx, c, opts)
		p.Before = append(p.Before, f)
		switch f.Status {
		case finding.Unknown:
			p.Reason = "pqcheck changes nothing it cannot measure: the audit of " + c + " is unknown (" + f.Detail + ")"
			return p
		case finding.Capable:
			capable++
		default:
			if first == "" {
				first = c
			}
		}
	}
	if capable == len(t.clients) {
		p.State = FixNothing
		p.Reason = "every client that reads it is already set to offer a hybrid exchange first (capable); " + proveHint
		data, rerr := readConfig(t.path)
		switch {
		case errors.Is(rerr, os.ErrNotExist):
			// No file: no named hosts, nothing checked.
		case rerr != nil:
			p.State, p.Reason = FixRefused, "cannot read "+t.path+": "+rerr.Error()
		default:
			if cerr := checkConfigLines(data); cerr != nil {
				// A file fix would refuse to edit is also a file whose
				// named hosts fix cannot check: still "no change"
				// (exit 0), but the named-hosts line says they were not
				// checked and why.
				p.scopeNotChecked = strings.TrimPrefix(cerr.Error(), errEdit.Error()+": ")
				p.Reason = "every client's default for hosts without their own settings already offers a hybrid exchange first, while named hosts in this file were not checked (capable); " + proveHint
			} else {
				var hosts []string
				hosts, p.scopeOmitted, p.scopeWildcards, p.scopeIncludes = hostScope(data)
				p.scopeChecked = len(hosts)
				slices.Sort(hosts)
				for _, h := range hosts {
					class, first := false, ""
					for _, c := range t.clients {
						r, err := Resolve(ctx, c, h, Options{ConfigFile: fx.ConfigFile}, noCanonicalize...)
						if err != nil {
							p.State, p.Reason = FixRefused, "cannot read the settings of host "+h+" with "+c+": "+err.Error()
							return p
						}
						if !class && Classify(r.Kex).Status != finding.Capable {
							class = true
							if len(r.Kex) > 0 {
								first = r.Kex[0]
							}
						}
					}
					if class {
						p.classicalHosts = append(p.classicalHosts, namedClassical{h, first})
					}
				}
				if len(p.classicalHosts) > 0 {
					p.Reason = "every client's default for hosts without their own settings already offers a hybrid exchange first, while " + namedHostCount(len(p.classicalHosts)) + " stayed classical (capable); " + proveHint
				}
			}
		}
		return p
	}

	// Names every client lists: an unknown name in the file stops a client
	// from reading the config at all (docs/FACTS.md).
	var common []string
	var lists []string
	for i, c := range t.clients {
		hy, err := clientHybrids(ctx, c)
		if err != nil {
			p.Reason = "ssh -Q kex failed for " + c + ": " + err.Error()
			return p
		}
		lists = append(lists, fmt.Sprintf("%s lists %s", c, orNone(hy)))
		if i == 0 {
			common = hy
		} else {
			common = slices.DeleteFunc(common, func(n string) bool { return !slices.Contains(hy, n) })
		}
	}
	if len(common) == 0 {
		p.Reason = "no hybrid exchange is listed by every client that reads this file (" + strings.Join(lists, "; ") +
			"); a name one of them does not know would stop it from reading the config, so pqcheck suggests no line; upgrade the client without one"
		return p
	}
	p.defaults = map[string][]string{}
	p.hosts = map[string]map[string][]string{}
	for _, c := range t.clients {
		r, err := Resolve(ctx, c, placeholderA, opts, noCanonicalize...)
		if err != nil {
			p.Reason = "cannot read the default order of " + c + ": " + err.Error()
			return p
		}
		p.defaults[c] = r.Kex
	}
	// The first client that is not capable decides the order with its built-in default,
	// then the table. `ssh -Q kex` order is not a preference and is not used.
	builtin, berr := builtinKex(ctx, first)
	p.Hybrids = hybridOrder(common, builtin)
	if berr != nil {
		p.Order = "pqcheck's table order (" + first + ": " + berr.Error() + ")"
	} else {
		p.Order = "as in the built-in default of " + first + " (ssh -F none -G), then pqcheck's table order"
	}

	fi, err := os.Lstat(t.path)
	switch {
	case err == nil:
		p.exists, p.mode = true, fi.Mode().Perm()
		if p.old, err = os.ReadFile(t.path); err != nil {
			p.Reason = "cannot read " + t.path + ": " + err.Error()
			return p
		}
	case errors.Is(err, os.ErrNotExist):
		p.mode = 0o600
	default:
		p.Reason = "cannot read " + t.path + ": " + err.Error()
		return p
	}
	p.new, p.Change, err = editConfig(p.old, p.Hybrids)
	if err != nil {
		p.Reason = err.Error() + "; the line to put first for hosts without their own settings: " + kexLine(p.Hybrids)
		return p
	}
	p.Diff = unifiedDiff(filepath.ToSlash(t.path), p.old, p.exists, p.new)

	var hosts []string
	hosts, p.scopeOmitted, p.scopeWildcards, p.scopeIncludes = hostScope(p.old)
	p.scopeChecked = len(hosts)
	for _, c := range t.clients {
		p.hosts[c] = map[string][]string{}
		for _, h := range hosts {
			r, err := Resolve(ctx, c, h, Options{ConfigFile: fx.ConfigFile}, noCanonicalize...)
			if err != nil {
				p.Reason = "cannot read the settings of host " + h + " with " + c + ": " + err.Error()
				return p
			}
			p.hosts[c][h] = r.Kex
		}
	}
	p.State, p.Reason = FixPlanned, ""
	return p
}

// homeNote says so when the home of t is not the account's home.
func (fx Fixer) homeNote(t target) string {
	if fx.ConfigFile != "" {
		return ""
	}
	home := filepath.Dir(filepath.Dir(t.path))
	acct, err := lookupAccountHome()
	if err == nil && sameDir(acct, home) {
		return ""
	}
	from := "the account database gives no home (" + fmt.Sprint(err) + ")"
	if err == nil {
		from = "the account database gives " + acct
	}
	return fmt.Sprintf("%s is not this account's home: %s; the path comes from %s (%s)", home, from, strings.Join(t.clients, ", "), t.how)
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

// readConfig reads up to maxConfigSize bytes of the config at path
// through the same regular-file check the audit uses, for the
// no-change path's named-host check.
func readConfig(path string) ([]byte, error) {
	f, _, err := openConfig(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxConfigSize {
		return nil, fmt.Errorf("the file is larger than %d bytes", maxConfigSize)
	}
	return data, nil
}

// namedHostsLine is the named-host check's outcome line: how many
// checked names stay hybrid and how many stay classical on settings of
// their own, and which categories the check could not cover — Include
// files, wildcard patterns, names past the bound. A file the allowlist
// refuses gets "not checked" with the refusing line instead.
func (p FixPlan) namedHostsLine() string {
	if p.scopeNotChecked != "" {
		return "  named hosts: not checked (" + p.scopeNotChecked + ")"
	}
	var missed []string
	if p.scopeIncludes > 0 {
		missed = append(missed, fmt.Sprintf("hosts in %d Include line(s)", p.scopeIncludes))
	}
	if p.scopeWildcards > 0 {
		missed = append(missed, fmt.Sprintf("%d wildcard pattern(s)", p.scopeWildcards))
	}
	if p.scopeOmitted > 0 {
		missed = append(missed, fmt.Sprintf("%d named host(s) past the %d-host limit", p.scopeOmitted, maxHosts))
	}
	hybrid := p.scopeChecked - len(p.classicalHosts)
	if len(missed) == 0 {
		return fmt.Sprintf("  named hosts: %d hybrid, %d stayed classical (this file only; Include files, wildcard patterns, and hosts past %d are not checked)", hybrid, len(p.classicalHosts), maxHosts)
	}
	return fmt.Sprintf("  named hosts: %d hybrid, %d stayed classical; not checked in this file: %s (Include files, wildcard patterns, and hosts past %d are not checked)", hybrid, len(p.classicalHosts), strings.Join(missed, ", "), maxHosts)
}

func orNone(list []string) string {
	if len(list) == 0 {
		return "no hybrid"
	}
	return strings.Join(list, ",")
}

// builtinKex returns the client's built-in key exchange order. With -F none
// ssh reads no config file, and -G opens no connection (docs/FACTS.md).
func builtinKex(ctx context.Context, c string) ([]string, error) {
	args := append([]string{"-F", "none"}, noCanonicalize...)
	o, _, err := runSSH(ctx, c, append(args, "-G", placeholderA)...)
	if err != nil {
		return nil, fmt.Errorf("ssh -F none -G failed: %v", err)
	}
	parsed := ParseG(string(o))
	if len(parsed.DuplicateKeys) > 0 {
		return nil, fmt.Errorf("ssh -F none -G output repeats %s, which one client's answer cannot hold", strings.Join(parsed.DuplicateKeys, ", "))
	}
	k := parsed.Kex
	if len(k) == 0 {
		return nil, errors.New("ssh -F none -G printed no kexalgorithms line")
	}
	return k, nil
}

// hybridOrder orders the candidates: those in the client's built-in
// default first, in its order, then the rest in kexTable's order.
func hybridOrder(cands, builtin []string) []string {
	var out []string
	for _, n := range builtin {
		if slices.Contains(cands, n) && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	for _, e := range kexTable {
		if slices.Contains(cands, e.name) && !slices.Contains(out, e.name) {
			out = append(out, e.name)
		}
	}
	return out
}

// clientHybrids returns the hybrids in kexTable that `ssh -Q kex` lists.
func clientHybrids(ctx context.Context, c string) ([]string, error) {
	o, _, err := runSSH(ctx, c, "-Q", "kex")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, n := range strings.Fields(string(o)) {
		if KindOf(n) == Hybrid && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out, nil
}

// proveHint ends every fix result that leaves ssh capable: a setting is
// not a negotiated exchange.
const proveHint = "to prove what a host negotiates, run `pqcheck verify ssh <host>`"

const otherClients = "an ssh program pqcheck did not find that reads this file must know these names too, or it stops reading the config"

func (fx Fixer) printPlan(p FixPlan) {
	where := p.Target
	if where == "" {
		where = "(not found)"
	}
	fx.say("ssh user config: %s", where)
	if p.How != "" {
		fx.say(" (path %s)", p.How)
	}
	fx.say("\n  read by: %s\n", strings.Join(p.Clients, ", "))
	if p.Home != "" {
		fx.say("  home:    %s\n", p.Home)
	}
	for _, f := range p.Before {
		fx.say("  before:  [%s] %s: %s\n", f.Status, f.Client, firstNonEmpty(f.Evidence, f.Detail))
	}
	switch p.State {
	case FixNothing:
		fx.say("  no change: %s\n", p.Reason)
		for _, cl := range p.classicalHosts {
			fx.say("  host %s: %s (unchanged; has its own setting)\n", cl.host, cl.first)
		}
		fx.say("%s\n", p.namedHostsLine())
	case FixRefused:
		fx.say("  no automatic change: %s\n", p.Reason)
	case FixPlanned:
		fx.say("  planned change: %s\n  hybrid order: %s\n  note: %s\n", p.Change, p.Order, otherClients)
		// unifiedDiff escapes the path in its header and every line it
		// shows, a TAB in a line excepted; the file pqcheck writes keeps its
		// own bytes.
		fmt.Fprint(fx.Out, p.Diff)
	}
}

// say writes fix output. Every string, error and fmt.Stringer argument
// (a path, an environment value, a client's report, an error that names a
// file) goes through report.Escape, so it cannot move the cursor,
// recolour the terminal, reorder the line or start a line of its own.
// format is pqcheck's own text; numbers are formatted as given.
func (fx Fixer) say(format string, args ...any) {
	for i, a := range args {
		switch v := a.(type) {
		case error:
			args[i] = report.Escape(v.Error())
		case fmt.Stringer:
			args[i] = report.Escape(v.String())
		default:
			if rv := reflect.ValueOf(a); rv.Kind() == reflect.String {
				args[i] = report.Escape(rv.String())
			}
		}
	}
	fmt.Fprintf(fx.Out, format, args...)
}

func planTargets(plans []FixPlan) []string {
	var out []string
	for _, p := range plans {
		out = append(out, p.Target)
	}
	return out
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (fx Fixer) footer() {
	fmt.Fprintln(fx.Out, "pqcheck changes SSH configuration only; browsers and the other audited items have no automatic fix (run `pqcheck audit` for advice).")
}

// Show prints the plan and writes nothing.
func (fx Fixer) Show(ctx context.Context) int {
	plans, err := fx.Plan(ctx)
	if err != nil {
		fx.say("pqcheck fix: %v\n", err)
		return FixExitNotDone
	}
	if msg := homeMismatch(planTargets(plans)); msg != "" {
		fx.say("pqcheck fix: %v\n", msg)
		return FixExitNotDone
	}
	if msg := looseDirs(planTargets(plans)); msg != "" {
		fx.say("pqcheck fix: %v\n", msg)
		return FixExitNotDone
	}
	code := FixExitOK
	for _, p := range plans {
		fx.printPlan(p)
		if p.State == FixRefused {
			code = FixExitNotDone
		}
	}
	fx.footer()
	return code
}
