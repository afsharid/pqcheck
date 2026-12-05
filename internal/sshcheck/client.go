package sshcheck

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Options are internal settings; the command line sets none of them.
type Options struct {
	// ConfigFile is passed to ssh as -F and is then the only file scanned
	// for "Match exec". Tests use it.
	ConfigFile string
	// Clients replaces Clients() for audit. Tests use it.
	Clients []string
	// skipPrescan leaves only the environment guard in place. Tests use it.
	skipPrescan bool
	// probes are the placeholder names audit asks ssh -G about. The prescan
	// then also refuses any Host or Match pattern other than "*" that
	// matches one of them.
	probes []string
}

// Client is what one OpenSSH client reports about its effective
// configuration for one host, read with `ssh -G`.
type Client struct {
	Hostname         string
	Port             string
	Kex              []string // kexalgorithms, in order
	HostKeys         []string // hostkeyalgorithms, in order
	HostKeyAlias     string
	UserKnownHosts   []string
	GlobalKnownHosts []string
	Proxy            string // proxyjump or proxycommand, if set
	AddressFamily    string // addressfamily, "" if absent
	// Host key rules OpenSSH applies that pqcheck checks too.
	RevokedHostKeys       string   // revokedhostkeys, "none" or a path
	KnownHostsCommand     string   // knownhostscommand, "none" or a command pqcheck never runs
	RequiredRSASize       int      // requiredrsasize, 0 if absent
	CASignatureAlgorithms []string // casignaturealgorithms, nil if absent
	// Settings that keep a known_hosts match from proving the host key
	// ssh would accept (hostKeyMatchLimits).
	GSSAPIKeyExchange string // gssapikeyexchange, a Debian patch; "" if absent
	CheckHostIP       string // checkhostip, "" if absent
	BindAddress       string // bindaddress, "" if absent
	BindInterface     string // bindinterface, "" if absent
	// sshPath is the client Resolve ran; on Windows it maps the MSYS paths
	// of Git for Windows' ssh (scanner.localPath).
	sshPath string
	// khSet names, for the user [0] and global [1] known_hosts lists, the
	// first config line Resolve's scan saw setting the list ("" if none).
	// khProven says the scan covered every config file ssh read, saw no
	// such line, and pqcheck passed no such option, so ssh -G printed
	// OpenSSH's built-in default (loadKnownHosts).
	khSet    [2]string
	khProven [2]bool
	// hkaProven says the scan covered every config file ssh read, saw no
	// line that may set HostKeyAlgorithms, and pqcheck passed no such
	// option, so OpenSSH puts the host key algorithms of the key types
	// known_hosts holds first (sshHostKeyOrder).
	hkaProven bool
}

var (
	errNoSSH = errors.New("no ssh client found on PATH or in the usual places")
	// errMatchExec reports a configuration that needs a command run to be
	// evaluated. pqcheck never runs it.
	errMatchExec = errors.New(`the ssh configuration uses "Match exec", which runs a command; pqcheck does not run it`)
)

// noShell is the shell ssh is told to use for "Match exec". It does not
// exist, so OpenSSH stops with `Shell "..." is not executable` instead of
// running the command (readconf.c, execute_in_shell). Windows' own OpenSSH
// ignores SHELL and calls system(); the prescan covers it (docs/FACTS.md).
const noShell = "/nonexistent/pqcheck-refuses-match-exec"

func guardedEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if strings.EqualFold(k, "SHELL") || strings.EqualFold(k, "COMSPEC") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "SHELL="+noShell, "COMSPEC="+noShell)
}

const (
	// maxSSHOutput bounds each of stdout and stderr kept from one ssh run.
	// Past it the client is killed and runSSH returns errSSHOutputTooLarge,
	// so cut output is never parsed.
	maxSSHOutput = 1 << 20
	// sshWaitDelay bounds the wait for ssh's pipes once the client exited
	// or was killed: a child of ssh that keeps them open (a ProxyCommand,
	// say) does not hold pqcheck.
	sshWaitDelay = 2 * time.Second
)

var errSSHOutputTooLarge = errors.New("ssh output larger than the limit")

// runSSH runs one ssh client directly, without a shell, with the guarded
// environment and stdin closed, and with the bounds above. Tests replace
// it.
var runSSH = func(ctx context.Context, path string, args ...string) (stdout, stderr []byte, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	o := &cappedBuf{max: maxSSHOutput, full: cancel}
	e := &cappedBuf{max: maxSSHOutput, full: cancel}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = guardedEnv()
	cmd.Stdout, cmd.Stderr = o, e
	cmd.WaitDelay = sshWaitDelay
	err = cmd.Run()
	if o.over || e.over {
		return o.buf.Bytes(), e.buf.Bytes(), fmt.Errorf("%s: %w (%d bytes)", path, errSSHOutputTooLarge, maxSSHOutput)
	}
	if err != nil && (bytes.Contains(e.buf.Bytes(), []byte(noShell)) || bytes.Contains(bytes.ToLower(e.buf.Bytes()), []byte("match exec"))) {
		err = errMatchExec
	}
	return o.buf.Bytes(), e.buf.Bytes(), err
}

// cappedBuf keeps the first max bytes written to it. A write past max
// marks it over and calls full, which stops the client; the rest is
// dropped so the client never blocks on a full pipe.
type cappedBuf struct {
	buf  bytes.Buffer
	max  int
	over bool
	full func()
}

func (c *cappedBuf) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); len(p) > room {
		c.buf.Write(p[:max(room, 0)])
		if !c.over {
			c.over = true
			c.full()
		}
		return len(p), nil
	}
	return c.buf.Write(p)
}

// Version returns the first line of `ssh -V`, which OpenSSH prints on stderr.
func Version(ctx context.Context, path string) (string, error) {
	o, e, err := runSSH(ctx, path, "-V")
	if err != nil {
		return "", fmt.Errorf("ssh -V: %w", err)
	}
	for _, out := range [][]byte{e, o} {
		if line := firstLine(string(out)); line != "" {
			return line, nil
		}
	}
	return "", errors.New("ssh -V printed nothing")
}

// validHost rejects names ssh could read as an option or that hold spaces.
func validHost(host string) bool {
	return host != "" && !strings.HasPrefix(host, "-") && !strings.ContainsFunc(host, func(r rune) bool {
		return r <= ' ' || r == 0x7f
	})
}

// Resolve returns the client's effective configuration for host. extra
// arguments go before -G. It runs no command from the configuration: a
// prescan refuses "Match exec", and the guarded environment stops one the
// prescan missed. ssh runs with -v, and Resolve then checks that every
// configuration file ssh reports reading was scanned too (coverage.go).
func Resolve(ctx context.Context, path, host string, opts Options, extra ...string) (Client, error) {
	if !validHost(host) {
		return Client{}, fmt.Errorf("invalid host %q", host)
	}
	sc := &scanner{probes: opts.probes, sshPath: path}
	user := ""
	if !opts.skipPrescan {
		var err error
		if user, err = sc.roots(path, opts.ConfigFile); err != nil {
			return Client{}, err
		}
	}
	var args []string
	if opts.ConfigFile != "" {
		args = append(args, "-F", opts.ConfigFile)
	}
	args = append(args, extra...)
	args = append(args, "-v", "-G", host)
	runG := func() ([]byte, []byte, error) {
		o, e, err := runSSH(ctx, path, args...)
		if err != nil && !errors.Is(err, errMatchExec) {
			err = fmt.Errorf("ssh -G: %w", err)
		}
		return o, e, err
	}
	o, e, err := runG()
	if err != nil {
		return Client{}, err
	}
	if !opts.skipPrescan {
		added, err := sc.cover(parseReadReport(string(e)), user)
		if err != nil {
			return Client{}, err
		}
		if added > 0 {
			// The first run read a file the prescan had not scanned; it is
			// scanned now, and the answer comes from a second run.
			if o, e, err = runG(); err != nil {
				return Client{}, err
			}
			if added, err = sc.cover(parseReadReport(string(e)), user); err != nil {
				return Client{}, err
			}
			if added > 0 {
				return Client{}, fmt.Errorf("%w: the second `ssh -v -G` run read a file the first did not", errCoverage)
			}
		}
		if err := sc.unchanged(); err != nil {
			return Client{}, err
		}
	}
	c := ParseG(string(o))
	c.sshPath = path
	c.khSet = [2]string{sc.set[kwUserKnownHosts], sc.set[kwGlobalKnownHosts]}
	passes := func(kw string) bool {
		return slices.ContainsFunc(extra, func(a string) bool { return strings.Contains(strings.ToLower(a), kw) })
	}
	passed := passes("knownhostsfile")
	for i := range c.khProven {
		c.khProven[i] = !opts.skipPrescan && !passed && c.khSet[i] == ""
	}
	c.hkaProven = !opts.skipPrescan && !passes(scanKeywords[kwHostKeyAlgorithms]) && sc.set[kwHostKeyAlgorithms] == ""
	if len(c.Kex) == 0 {
		return c, errors.New("no kexalgorithms line in `ssh -G` output")
	}
	return c, nil
}

// knownHostsList splits a UserKnownHostsFile or GlobalKnownHostsFile value
// as `ssh -G` prints it: the paths joined by one space, unquoted, so a path
// with a space in it splits too (docs/FACTS.md "A home path with a
// space"). It splits at each single space and joins a part that does not
// start a path (startsPath), an empty one included, to the one before it
// with one space, so each entry keeps the white space ssh -G printed: a
// tab or a run of spaces stays in it, and loadKnownHosts refuses it. A
// first part that does not start a path stays on its own; loadKnownHosts
// refuses it.
func knownHostsList(value string) []string {
	if value == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(value, " ") {
		if len(out) > 0 && !startsPath(p) {
			out[len(out)-1] += " " + p
			continue
		}
		out = append(out, p)
	}
	return out
}

// rawValue returns the value of an `ssh -G` line as printed: after the
// key and one space. Only on Windows, where ssh ends its lines with CRLF,
// is a CR at the end removed. Elsewhere a file name may end in a CR, which
// ssh -G prints as it is; it stays in the value, and loadKnownHosts
// refuses it as white space other than one space.
func rawValue(line string) string {
	if scanGOOS == "windows" {
		line = strings.TrimSuffix(line, "\r")
	}
	_, v, _ := strings.Cut(strings.TrimLeft(line, " \t"), " ")
	return v
}

// startsPath reports whether p can begin one known_hosts path: "~", a
// "%" token, "none", or an absolute path. On Windows that is a drive path,
// a path from the root, Win32-OpenSSH's "__PROGRAMDATA__" form or the POSIX
// form of Git for Windows' ssh (scanner.localPath).
func startsPath(p string) bool {
	switch {
	case strings.HasPrefix(p, "~"), strings.HasPrefix(p, "%"), strings.EqualFold(p, "none"):
		return true
	case scanGOOS != "windows":
		return strings.HasPrefix(p, "/")
	}
	const pd = "__PROGRAMDATA__"
	return strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) || isDrivePath(p) ||
		len(p) >= len(pd) && strings.EqualFold(p[:len(pd)], pd)
}

// ParseG parses `ssh -G` output. A value is the text after the key and
// one space, exactly as printed: it is not trimmed, so a value that is
// only white space stays white space and fails the later checks. Only a
// single CR at the end of a line is dropped, for the CRLF line endings of
// Windows' own ssh.
func ParseG(out string) Client {
	var c Client
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		// khLine keeps the raw line for the known_hosts path values, where
		// a trailing CR stays part of a file name on POSIX (rawValue).
		khLine := line
		line = strings.TrimSuffix(line, "\r")
		key, value, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		key = strings.ToLower(key)
		if seen[key] {
			continue
		}
		seen[key] = true
		switch key {
		case "hostname":
			c.Hostname = value
		case "port":
			c.Port = value
		case "kexalgorithms":
			c.Kex = splitList(value)
		case "hostkeyalgorithms":
			c.HostKeys = splitList(value)
		case "hostkeyalias":
			c.HostKeyAlias = value
		case "addressfamily":
			c.AddressFamily = value
		case "userknownhostsfile":
			c.UserKnownHosts = knownHostsList(rawValue(khLine))
		case "globalknownhostsfile":
			c.GlobalKnownHosts = knownHostsList(rawValue(khLine))
		case "revokedhostkeys":
			c.RevokedHostKeys = value
		case "knownhostscommand":
			c.KnownHostsCommand = value
		case "gssapikeyexchange":
			c.GSSAPIKeyExchange = value
		case "checkhostip":
			c.CheckHostIP = value
		case "bindaddress":
			c.BindAddress = value
		case "bindinterface":
			c.BindInterface = value
		case "requiredrsasize":
			c.RequiredRSASize, _ = strconv.Atoi(value)
		case "casignaturealgorithms":
			c.CASignatureAlgorithms = splitList(value)
		case "proxyjump", "proxycommand":
			if value != "" && !strings.EqualFold(value, "none") && c.Proxy == "" {
				c.Proxy = key + " " + value
			}
		}
	}
	return c
}

func splitList(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return strings.TrimSpace(line)
}

// configRoot is one configuration file ssh reads before any Include.
type configRoot struct {
	path    string
	baseDir string // where relative Include paths start
}

// configRoots lists the files the client may read, and the file pqcheck
// takes for the user configuration ("" if the account database gives no
// home directory). OpenSSH reads <pw_dir>/.ssh/config, where pw_dir comes
// from getpwuid(getuid()), not from $HOME (ssh.c, docs/FACTS.md). Scanning
// a file the client does not read only makes pqcheck more cautious; a file
// the client reads but this list misses is caught by cover.
func configRoots(sshPath, configFile string) ([]configRoot, string) {
	// Relative Include lines in the user file start at ~/.ssh, which glob
	// expands with $HOME (readconf.c, openbsd-compat/glob.c globtilde).
	userDir := filepath.Join(tildeHome(), ".ssh")
	if configFile != "" {
		// With -F, OpenSSH reads that file only.
		return []configRoot{{configFile, userDir}}, configFile
	}
	var roots []configRoot
	user := ""
	if home, err := lookupAccountHome(); err == nil {
		user = filepath.Join(home, ".ssh", "config")
		roots = append(roots, configRoot{user, userDir})
	}
	add := func(dir string) {
		roots = append(roots, configRoot{filepath.Join(dir, "ssh_config"), dir})
	}
	if runtime.GOOS == "windows" {
		if pd := envDir("ProgramData"); pd != "" {
			add(filepath.Join(pd, "ssh"))
		}
	} else {
		add("/etc/ssh")
	}
	// <prefix>/bin/ssh reads <prefix>/etc/ssh/ssh_config (Git's
	// usr/bin/ssh.exe under an MSYS root one level higher). Homebrew links
	// <prefix>/bin/ssh to its Cellar but configures --sysconfdir
	// <prefix>/etc/ssh, so the unresolved path counts too.
	dirs := []string{filepath.Dir(sshPath)}
	if real, err := filepath.EvalSymlinks(sshPath); err == nil {
		dirs = append(dirs, filepath.Dir(real))
	}
	for _, bin := range dirs {
		add(filepath.Join(filepath.Dir(bin), "etc", "ssh"))
		add(filepath.Join(filepath.Dir(filepath.Dir(bin)), "etc", "ssh"))
	}
	return roots, user
}

// tildeHome is the directory a leading "~/" in an Include means: $HOME
// (%USERPROFILE% on Windows), then the account database, as glob(3)
// GLOB_TILDE does (openbsd-compat/glob.c globtilde).
func tildeHome() string {
	if h, err := os.UserHomeDir(); err == nil {
		return h
	}
	h, _ := lookupAccountHome()
	return h
}

// scanGOOS selects the Windows or POSIX path rules of the prescan. Tests
// set it to run either rule set on any system.
var scanGOOS = runtime.GOOS

// errProbeMatch reports a Host or Match pattern that names audit's
// placeholder host, so the placeholder's order is not the default.
var errProbeMatch = errors.New("a Host or Match pattern matches pqcheck's probe name; the default cannot be observed")

// errMatchCriterion reports a Match criterion whose result can change with
// how or where ssh is invoked (canonical, user, localnetwork, tagged, ...),
// so the probe's order is not the default for every connection.
var errMatchCriterion = errors.New("a Match criterion depends on how or where ssh is invoked; the default cannot be observed")

// stableCriteria are the Match criteria audit can vouch for: they give the
// same answer for every invocation with the same host name. The value says
// whether the criterion takes an argument. Any other criterion, including
// ones OpenSSH adds later, gives errMatchCriterion.
var stableCriteria = map[string]bool{
	"all": false, "final": false,
	"host": true, "originalhost": true, "localuser": true, "version": true,
}

// prescan looks for "Match ... exec" in the files the client reads,
// following Include. It runs nothing.
func prescan(sshPath, configFile string) error { return prescanProbes(sshPath, configFile, nil) }

func prescanProbes(sshPath, configFile string, probes []string) error {
	_, err := (&scanner{probes: probes, sshPath: sshPath}).roots(sshPath, configFile)
	return err
}

type scanner struct {
	probes  []string
	sshPath string
	// scanned holds every file opened, for cover and unchanged.
	scanned []scannedFile
	// set holds, for each of scanKeywords, the first line seen that may
	// set it, as "path" line n.
	set [len(scanKeywords)]string
}

// scannedFile is one file as the prescan read it.
type scannedFile struct {
	path string
	info os.FileInfo
	sum  [sha256.Size]byte
}

// maxConfigSize bounds one config file pqcheck reads.
const maxConfigSize = 4 << 20

// roots scans every root and returns the user configuration path.
func (sc *scanner) roots(sshPath, configFile string) (string, error) {
	roots, user := configRoots(sshPath, configFile)
	for _, r := range roots {
		if err := sc.file(r.path, r.baseDir, 0); err != nil {
			return user, err
		}
	}
	return user, nil
}

func (sc *scanner) file(path, baseDir string, depth int) error {
	if depth > 16 {
		return fmt.Errorf("ssh config Include nesting deeper than 16 at %s", path)
	}
	f, fi, err := openConfig(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("cannot read ssh config %s: %w", path, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigSize+1))
	if err != nil {
		return fmt.Errorf("cannot read ssh config %s: %w", path, err)
	}
	if len(data) > maxConfigSize {
		return fmt.Errorf("ssh config %s is larger than %d bytes", path, maxConfigSize)
	}
	sc.scanned = append(sc.scanned, scannedFile{path: path, info: fi, sum: sha256.Sum256(data)})
	bs := bufio.NewScanner(bytes.NewReader(data))
	bs.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for n := 1; bs.Scan(); n++ {
		pats, err := sc.line(bs.Text())
		if err != nil {
			return fmt.Errorf("%w (%s line %d)", err, path, n)
		}
		if i := scanKeyword(bs.Text()); i >= 0 && sc.set[i] == "" {
			sc.set[i] = fmt.Sprintf("%q line %d", path, n)
		}
		if depth < 0 {
			// cover scans a file ssh reported; the files its Include lines
			// opened are reported, and so checked, on their own.
			continue
		}
		for _, pat := range pats {
			if err := sc.include(pat, baseDir, depth); err != nil {
				return err
			}
		}
	}
	if err := bs.Err(); err != nil {
		return fmt.Errorf("cannot read ssh config %s: %w", path, err)
	}
	return nil
}

// errInclude reports an Include line outside the plain form pqcheck reads.
var errInclude = errors.New("cannot resolve an ssh config Include line without ssh's own parser")

// scanLine checks one config line without probe names.
func scanLine(raw string) ([]string, error) { return (&scanner{}).line(raw) }

// line checks one config line and returns the Include patterns on it.
//
// It does not imitate OpenSSH's parser; it accepts a superset of what that
// parser would run. In OpenSSH (V_10_5_P1) process_config_line_depth takes
// the keyword with strdelim_internal (misc.c), which splits on space, tab,
// CR, LF, '=' and '"' and skips one leading empty token, and match_cfg_line
// splits the rest with argv_split, which handles both quote kinds and
// backslash escapes. So: after deleting every quote and backslash and the
// leading space, tab, CR and '=', a line starting with "match" that contains
// "exec" anywhere is refused, and an Include must be in one plain form or
// the result is unknown. A false alarm costs an unknown; a miss runs a
// command.
func (sc *scanner) line(raw string) ([]string, error) {
	norm, ok := configNorm(raw)
	if !ok {
		return nil, nil
	}
	if strings.HasPrefix(norm, "match") && strings.Contains(norm[len("match"):], "exec") {
		return nil, errMatchExec
	}
	for _, kw := range []string{"host", "match"} {
		if strings.HasPrefix(norm, kw) {
			if err := sc.probeCheck(norm[len(kw):]); err != nil {
				return nil, err
			}
		}
	}
	if strings.HasPrefix(norm, "match") {
		if err := sc.criteriaCheck(norm[len("match"):]); err != nil {
			return nil, err
		}
	}
	if strings.HasPrefix(norm, "include") {
		return plainInclude(raw, scanGOOS)
	}
	return nil, nil
}

// configNorm returns raw as scanner.line compares it: every quote and
// backslash deleted, lowercased, the leading space, tab, CR and '='
// trimmed. ok is false for a comment line.
func configNorm(raw string) (norm string, ok bool) {
	if strings.HasPrefix(strings.TrimLeft(raw, " \t\r"), "#") {
		return "", false
	}
	norm = strings.ToLower(strings.NewReplacer(`"`, "", "'", "", `\`, "").Replace(raw))
	return strings.TrimLeft(norm, " \t\r="), true
}

// scanKeywords are the config keywords whose lines the scan records
// (scanner.set), lowercased; the kw constants index them.
var scanKeywords = [...]string{
	kwUserKnownHosts:    "userknownhostsfile",
	kwGlobalKnownHosts:  "globalknownhostsfile",
	kwHostKeyAlgorithms: "hostkeyalgorithms",
}

const (
	kwUserKnownHosts = iota
	kwGlobalKnownHosts
	kwHostKeyAlgorithms
)

// scanKeyword returns the index in scanKeywords of the keyword a line may
// set, or -1. Like scanner.line it takes a superset: any line whose
// normalized form starts with the keyword, in any Host or Match block. A
// false match costs only the proof that the setting is OpenSSH's default.
func scanKeyword(raw string) int {
	norm, ok := configNorm(raw)
	if !ok {
		return -1
	}
	for i, kw := range scanKeywords {
		if strings.HasPrefix(norm, kw) {
			return i
		}
	}
	return -1
}

// probeCheck applies audit's rule to the text after a "host" or "match"
// prefix. Every line with that prefix counts, HostName and
// HostKeyAlgorithms too (a false alarm costs an unknown). The text is cut at
// space, tab, CR, ',' and '='; leading '!' are dropped; any part other than
// "*" that matches a probe name the way OpenSSH's match_pattern does
// (match.c: '*' any run, '?' one character; match_pattern_list lowercases
// the pattern) refuses the line.
func (sc *scanner) probeCheck(rest string) error {
	if len(sc.probes) == 0 {
		return nil
	}
	parts := strings.FieldsFunc(rest, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\r' || r == ',' || r == '='
	})
	for _, p := range parts {
		p = strings.TrimLeft(p, "!")
		if p == "" || p == "*" {
			continue
		}
		for _, name := range sc.probes {
			if wildMatch(p, strings.ToLower(name)) {
				return fmt.Errorf("%w (pattern %q, probe name %s)", errProbeMatch, p, name)
			}
		}
	}
	return nil
}

// criteriaCheck walks the criteria after "match" (audit only). Parts are
// cut at space, tab, CR and '='; a comma does not cut here. At each
// criterion position leading '!' are dropped; '#' ends the walk, as ssh
// stops at a comment; a stable criterion is passed, with its argument when
// it takes one; anything else is errMatchCriterion. A part shifted by a
// quoted space also lands here and gives unknown, which is accepted.
func (sc *scanner) criteriaCheck(rest string) error {
	if len(sc.probes) == 0 {
		return nil
	}
	parts := strings.FieldsFunc(rest, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\r' || r == '='
	})
	for i := 0; i < len(parts); i++ {
		p := strings.TrimLeft(parts[i], "!")
		if strings.HasPrefix(p, "#") {
			return nil
		}
		takesArg, ok := stableCriteria[p]
		if !ok {
			return fmt.Errorf("%w (criterion %q)", errMatchCriterion, p)
		}
		if takesArg {
			i++
		}
	}
	return nil
}

// wildMatch reports whether pattern, with '*' for any run and '?' for one
// byte and every other byte literal, matches all of s.
func wildMatch(pattern, s string) bool {
	if pattern == "" {
		return s == ""
	}
	switch pattern[0] {
	case '*':
		for i := 0; i <= len(s); i++ {
			if wildMatch(pattern[1:], s[i:]) {
				return true
			}
		}
		return false
	case '?':
		return s != "" && wildMatch(pattern[1:], s[1:])
	}
	return s != "" && s[0] == pattern[0] && wildMatch(pattern[1:], s[1:])
}

// plainInclude accepts only: leading space or tab, an unquoted Include
// keyword in any case, space/tab or one '=' (with optional space around it),
// then one or more arguments separated by space or tab. Each argument is
// unquoted, or wholly inside one pair of "..." or '...' with no quote inside
// and not empty. An unquoted argument starting with '#' ends the list, as in
// argv_split. Anything else is errInclude.
//
// After these exclusions a pattern holds no '[' and, outside Windows, no
// backslash, so its only wildcards are '*' and '?'. For those
// filepath.Glob matches a superset of glob(3): it also matches names that
// start with a dot. On Windows foldCase makes the match case-insensitive.
func plainInclude(raw, goos string) ([]string, error) {
	fail := func(why string) ([]string, error) {
		return nil, fmt.Errorf("%w (%s): %q", errInclude, why, raw)
	}
	if !utf8.ValidString(raw) {
		return fail("invalid UTF-8")
	}
	for _, r := range raw {
		if (r < 0x20 && r != '\t') || r == 0x7f {
			return fail("control character")
		}
	}
	switch {
	case strings.ContainsAny(raw, "[%"), strings.Contains(raw, "${"):
		return fail("pattern, token or variable pqcheck does not expand")
	case strings.Contains(strings.ToLower(raw), "__programdata__"):
		return fail("Win32-OpenSSH __PROGRAMDATA__ placeholder")
	case goos != "windows" && strings.Contains(raw, `\`):
		return fail("backslash")
	case goos == "windows" && (strings.Contains(raw, `\\`) || strings.Contains(raw, `\"`) ||
		strings.Contains(raw, `\'`) || strings.Contains(raw, `\ `)):
		return fail("backslash escape")
	}

	rest := strings.TrimLeft(raw, " \t")
	if len(rest) < len("include") || !strings.EqualFold(rest[:len("include")], "include") {
		return fail("keyword")
	}
	rest = rest[len("include"):]
	afterSpace := strings.TrimLeft(rest, " \t")
	switch {
	case strings.HasPrefix(afterSpace, "="):
		rest = strings.TrimLeft(afterSpace[1:], " \t")
	case len(afterSpace) < len(rest):
		rest = afterSpace
	default:
		return fail("keyword")
	}

	var args []string
	for rest != "" {
		var arg string
		if q := rest[0]; q == '"' || q == '\'' {
			end := strings.IndexByte(rest[1:], q)
			if end < 0 {
				return fail("unclosed quote")
			}
			arg, rest = rest[1:1+end], rest[2+end:]
			if arg == "" || strings.ContainsAny(arg, `"'`) {
				return fail("quoted argument")
			}
			if rest != "" && rest[0] != ' ' && rest[0] != '\t' {
				return fail("text after a quote")
			}
		} else {
			end := strings.IndexAny(rest, " \t")
			if end < 0 {
				end = len(rest)
			}
			arg, rest = rest[:end], rest[end:]
			if strings.HasPrefix(arg, "#") {
				break
			}
			if strings.ContainsAny(arg, `"'=`) {
				return fail("quote or '=' inside an argument")
			}
		}
		if why := includeArgProblem(arg, goos); why != "" {
			return fail(why)
		}
		args = append(args, arg)
		rest = strings.TrimLeft(rest, " \t")
	}
	if len(args) == 0 {
		return fail("no argument")
	}
	return args, nil
}

// includeArgProblem checks one Include path. A '~' is special only as the
// first character, as in glob(3) GLOB_TILDE (openbsd-compat/glob.c
// globtilde); "~/" (and "~\" on Windows) means the home directory, any other
// leading '~' form is refused, and a '~' elsewhere is an ordinary character.
// On Windows only three forms are read: a drive path ("X:\" or "X:/"), a
// home path, or a relative path that starts with no slash and holds no ':'.
// A rooted path without a drive is not absolute to filepath and would be
// joined to the wrong directory.
func includeArgProblem(arg, goos string) string {
	if strings.HasPrefix(arg, "~") {
		if strings.HasPrefix(arg, "~/") || goos == "windows" && strings.HasPrefix(arg, `~\`) {
			return ""
		}
		return "~ form"
	}
	if goos != "windows" {
		return ""
	}
	if isDrivePath(arg) {
		return ""
	}
	if strings.HasPrefix(arg, "/") || strings.HasPrefix(arg, `\`) || strings.Contains(arg, ":") {
		return "Windows path form"
	}
	return ""
}

func isDrivePath(p string) bool {
	if len(p) < 3 || p[1] != ':' || (p[2] != '/' && p[2] != '\\') {
		return false
	}
	c := p[0] | 0x20
	return c >= 'a' && c <= 'z'
}

// foldCase turns every ASCII letter of each path component that holds '*'
// or '?' into a [xX] class, so filepath.Glob matches those components
// case-insensitively, as Windows file names compare. Components without a
// wildcard stay literal: filepath.Glob then opens them as a path, which also
// finds 8.3 short names such as RUNNER~1 that a directory listing would not
// show. The input holds no '[' (plainInclude refuses it), so the classes it
// makes are the only ones.
func foldCase(pat string) string {
	var b strings.Builder
	start := 0
	for i := 0; i <= len(pat); i++ {
		if i < len(pat) && pat[i] != '/' && pat[i] != '\\' {
			continue
		}
		comp := pat[start:i]
		if strings.ContainsAny(comp, "*?") {
			for _, r := range comp {
				if lo, up := unicode.ToLower(r), unicode.ToUpper(r); r < 0x80 && lo != up {
					b.WriteString("[" + string(lo) + string(up) + "]")
					continue
				}
				b.WriteRune(r)
			}
		} else {
			b.WriteString(comp)
		}
		if i < len(pat) {
			b.WriteByte(pat[i])
		}
		start = i + 1
	}
	return b.String()
}

func (sc *scanner) include(pat, baseDir string, depth int) error {
	if strings.HasPrefix(pat, "~") {
		home := tildeHome()
		if home == "" {
			return fmt.Errorf("%w: no home directory for %q", errInclude, pat)
		}
		pat = filepath.Join(home, pat[2:])
	} else if !filepath.IsAbs(pat) {
		pat = filepath.Join(baseDir, pat)
	}
	if scanGOOS == "windows" {
		pat = foldCase(pat)
	}
	matches, err := filepath.Glob(pat)
	if err != nil {
		return fmt.Errorf("%w: bad pattern %q: %v", errInclude, pat, err)
	}
	for _, m := range matches {
		if err := sc.file(m, baseDir, depth+1); err != nil {
			return err
		}
	}
	return nil
}
