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
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch keyword, rest := splitKeyword(line); keyword {
		case "match":
			// Deliberately cruder than OpenSSH's parser: any "exec" left
			// after removing quotes and backslashes counts. A false alarm
			// costs an unknown; a miss runs a command.
			if strings.Contains(rest, "exec") {
				return fmt.Errorf("%w (%s line %d)", errMatchExec, path, n)
			}
		case "include":
			pats, err := includePatterns(line)
			if err != nil {
				return fmt.Errorf("%s line %d: %w", path, n, err)
			}
			for _, pat := range pats {
				if err := scanInclude(pat, baseDir, depth); err != nil {
					return err
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("cannot read ssh config %s: %w", path, err)
	}
	return nil
}

// splitKeyword drops every quote and backslash, lowercases the line and
// splits it at the first space, tab or "=".
func splitKeyword(line string) (keyword, rest string) {
	l := strings.ToLower(strings.NewReplacer(`"`, "", "'", "", `\`, "").Replace(line))
	i := strings.IndexAny(l, " \t=")
	if i < 0 {
		return l, ""
	}
	return l[:i], l[i+1:]
}

// includePatterns returns the paths of one Include line. Both quote kinds
// group. Anything pqcheck cannot resolve the way ssh would is an error, so
// the result becomes unknown.
func includePatterns(line string) ([]string, error) {
	var words []string
	var cur strings.Builder
	var quote rune
	have := false
	flush := func() {
		if have {
			words = append(words, cur.String())
		}
		cur.Reset()
		have = false
	}
	rs := []rune(line)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		switch {
		case r == '\\':
			if i+1 < len(rs) && (rs[i+1] == '"' || rs[i+1] == '\'') {
				return nil, fmt.Errorf("cannot resolve Include: backslash before a quote")
			}
			if runtime.GOOS != "windows" {
				return nil, fmt.Errorf("cannot resolve Include: backslash in %q", line)
			}
			cur.WriteRune(r)
			have = true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote, have = r, true
		case r == ' ' || r == '\t':
			flush()
		case r == '=' && len(words) == 0:
			flush()
		case r == '#' && !have:
			flush()
			return words[min(1, len(words)):], nil
		default:
			cur.WriteRune(r)
			have = true
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("cannot resolve Include: unclosed quote in %q", line)
	}
	flush()
	if len(words) == 0 {
		return nil, nil
	}
	return words[1:], nil
}

func scanInclude(pat, baseDir string, depth int) error {
	if strings.Contains(pat, "%") || strings.Contains(pat, "${") {
		return fmt.Errorf("cannot resolve ssh config Include %q without running ssh's token expansion", pat)
	}
	if strings.HasPrefix(pat, "~") {
		home, _ := os.UserHomeDir()
		switch {
		case pat == "~":
			pat = home
		case strings.HasPrefix(pat, "~/"), runtime.GOOS == "windows" && strings.HasPrefix(pat, `~\`):
			pat = filepath.Join(home, pat[2:])
		default:
			return fmt.Errorf("cannot resolve ssh config Include %q (~user form)", pat)
		}
	} else if !filepath.IsAbs(pat) {
		pat = filepath.Join(baseDir, pat)
	}
	matches, err := filepath.Glob(pat)
	if err != nil {
		return fmt.Errorf("bad ssh config Include %q: %w", pat, err)
	}
	for _, m := range matches {
		if err := scanFile(m, baseDir, depth+1); err != nil {
			return err
		}
	}
	return nil
}
