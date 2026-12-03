package sshcheck

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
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

// runSSH runs one ssh client directly, without a shell, with the guarded
// environment and stdin closed. Tests replace it.
var runSSH = func(ctx context.Context, path string, args ...string) (stdout, stderr []byte, err error) {
	var o, e bytes.Buffer
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = guardedEnv()
	cmd.Stdout, cmd.Stderr = &o, &e
	err = cmd.Run()
	if err != nil && (bytes.Contains(e.Bytes(), []byte(noShell)) || bytes.Contains(bytes.ToLower(e.Bytes()), []byte("match exec"))) {
		err = errMatchExec
	}
	return o.Bytes(), e.Bytes(), err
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
// prescan missed.
func Resolve(ctx context.Context, path, host string, opts Options, extra ...string) (Client, error) {
	if !validHost(host) {
		return Client{}, fmt.Errorf("invalid host %q", host)
	}
	if !opts.skipPrescan {
		if err := prescan(path, opts.ConfigFile); err != nil {
			return Client{}, err
		}
	}
	var args []string
	if opts.ConfigFile != "" {
		args = append(args, "-F", opts.ConfigFile)
	}
	args = append(args, extra...)
	args = append(args, "-G", host)
	o, _, err := runSSH(ctx, path, args...)
	if err != nil {
		if errors.Is(err, errMatchExec) {
			return Client{}, err
		}
		return Client{}, fmt.Errorf("ssh -G: %w", err)
	}
	c := ParseG(string(o))
	if len(c.Kex) == 0 {
		return c, errors.New("no kexalgorithms line in `ssh -G` output")
	}
	return c, nil
}

// ParseG parses `ssh -G` output. It accepts LF and CRLF line endings.
func ParseG(out string) Client {
	var c Client
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		key, value = strings.ToLower(key), strings.TrimSpace(value)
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
		case "userknownhostsfile":
			c.UserKnownHosts = strings.Fields(value)
		case "globalknownhostsfile":
			c.GlobalKnownHosts = strings.Fields(value)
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

// configRoots lists the files the client may read. Scanning a file the
// client does not read only makes pqcheck more cautious.
func configRoots(sshPath, configFile string) []configRoot {
	home, _ := os.UserHomeDir()
	userDir := filepath.Join(home, ".ssh")
	if configFile != "" {
		// With -F, OpenSSH reads that file only.
		return []configRoot{{configFile, userDir}}
	}
	roots := []configRoot{{filepath.Join(userDir, "config"), userDir}}
	add := func(dir string) {
		roots = append(roots, configRoot{filepath.Join(dir, "ssh_config"), dir})
	}
	if runtime.GOOS == "windows" {
		if pd := os.Getenv("ProgramData"); pd != "" {
			add(filepath.Join(pd, "ssh"))
		}
	} else {
		add("/etc/ssh")
	}
	// <prefix>/bin/ssh reads <prefix>/etc/ssh/ssh_config (Homebrew, Git's
	// usr/bin/ssh.exe under an MSYS root one level higher).
	if real, err := filepath.EvalSymlinks(sshPath); err == nil {
		bin := filepath.Dir(real)
		add(filepath.Join(filepath.Dir(bin), "etc", "ssh"))
		add(filepath.Join(filepath.Dir(filepath.Dir(bin)), "etc", "ssh"))
	}
	return roots
}

// prescan looks for "Match ... exec" in the files the client reads,
// following Include. It runs nothing.
func prescan(sshPath, configFile string) error {
	for _, r := range configRoots(sshPath, configFile) {
		if err := scanFile(r.path, r.baseDir, 0); err != nil {
			return err
		}
	}
	return nil
}

func scanFile(path, baseDir string, depth int) error {
	if depth > 16 {
		return fmt.Errorf("ssh config Include nesting deeper than 16 at %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("cannot read ssh config %s: %w", path, err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for n := 1; sc.Scan(); n++ {
		pats, err := scanLine(sc.Text())
		if err != nil {
			return fmt.Errorf("%w (%s line %d)", err, path, n)
		}
		for _, pat := range pats {
			if err := scanInclude(pat, baseDir, depth); err != nil {
				return err
			}
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("cannot read ssh config %s: %w", path, err)
	}
	return nil
}

// errInclude reports an Include line outside the plain form pqcheck reads.
var errInclude = errors.New("cannot resolve an ssh config Include line without ssh's own parser")

// scanLine checks one config line and returns the Include patterns on it.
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
func scanLine(raw string) ([]string, error) {
	if strings.HasPrefix(strings.TrimLeft(raw, " \t\r"), "#") {
		return nil, nil
	}
	norm := strings.ToLower(strings.NewReplacer(`"`, "", "'", "", `\`, "").Replace(raw))
	norm = strings.TrimLeft(norm, " \t\r=")
	switch {
	case strings.HasPrefix(norm, "match"):
		if strings.Contains(norm[len("match"):], "exec") {
			return nil, errMatchExec
		}
		return nil, nil
	case strings.HasPrefix(norm, "include"):
		return plainInclude(raw)
	}
	return nil, nil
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
// start with a dot.
func plainInclude(raw string) ([]string, error) {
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
	case runtime.GOOS != "windows" && strings.Contains(raw, `\`):
		return fail("backslash")
	case runtime.GOOS == "windows" && (strings.Contains(raw, `\\`) || strings.Contains(raw, `\"`) ||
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
		if strings.Contains(arg, "~") && !strings.HasPrefix(arg, "~/") &&
			!(runtime.GOOS == "windows" && strings.HasPrefix(arg, `~\`)) {
			return fail("~ form")
		}
		if strings.HasPrefix(arg, "~") && strings.Contains(arg[1:], "~") {
			return fail("~ form")
		}
		args = append(args, arg)
		rest = strings.TrimLeft(rest, " \t")
	}
	if len(args) == 0 {
		return fail("no argument")
	}
	return args, nil
}

func scanInclude(pat, baseDir string, depth int) error {
	if strings.HasPrefix(pat, "~") {
		home, _ := os.UserHomeDir()
		pat = filepath.Join(home, pat[2:])
	} else if !filepath.IsAbs(pat) {
		pat = filepath.Join(baseDir, pat)
	}
	matches, err := filepath.Glob(pat)
	if err != nil {
		return fmt.Errorf("%w: bad pattern %q: %v", errInclude, pat, err)
	}
	for _, m := range matches {
		if err := scanFile(m, baseDir, depth+1); err != nil {
			return err
		}
	}
	return nil
}
