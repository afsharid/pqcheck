package sshcheck

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// HowFound says how UserConfig found its answer.
type HowFound string

const (
	// Observed: `ssh -v -G` reported reading the file.
	Observed HowFound = "observed"
	// AccountDatabase: the file does not exist yet; the path is the
	// account's home directory from the account database plus .ssh/config.
	AccountDatabase HowFound = "account database"
	// ClientHome: the file does not exist yet; the path is the home
	// directory ssh itself reports (clientHome) plus .ssh/config.
	ClientHome HowFound = "ssh -F none -G userknownhostsfile"
)

// UserConfigPath is the user configuration file of one client.
type UserConfigPath struct {
	Path string
	How  HowFound
}

var errUserConfig = errors.New("cannot tell which user config file this ssh client reads")

// UserConfig answers which user configuration file the client at sshPath
// reads. It runs `ssh -v -G` for a placeholder host after the same prescan
// as audit (no command from the configuration runs, no connection opens).
// OpenSSH reads the user file before the system file (ssh.c
// process_config_files), so the user file, when it exists, is the first
// file logged and is named .ssh/config. Without one, the answer comes from
// the account database; if that fails too, the result is an error, never
// $HOME.
func UserConfig(ctx context.Context, sshPath string) (UserConfigPath, error) {
	sc := &scanner{sshPath: sshPath}
	if _, err := sc.roots(sshPath, ""); err != nil {
		return UserConfigPath{}, fmt.Errorf("%w: %v", errUserConfig, err)
	}
	args := append(append([]string{}, noCanonicalize...), "-v", "-G", placeholderA)
	_, e, err := runSSH(ctx, sshPath, args...)
	if err != nil {
		return UserConfigPath{}, fmt.Errorf("%w: ssh -G: %v", errUserConfig, err)
	}
	return userConfigFrom(sc, parseReadReport(string(e)), func() (string, HowFound, error) {
		return homeFor(ctx, sshPath)
	})
}

// homeFor returns the home directory a client takes ~/.ssh from when no
// user config exists yet. It prefers what the client reports (clientHome);
// without that, the account database. On POSIX OpenSSH the two are the
// same getpwuid value, so a difference is an error.
func homeFor(ctx context.Context, sshPath string) (string, HowFound, error) {
	acct, aerr := lookupAccountHome()
	h, err := clientHome(ctx, sshPath)
	if err != nil {
		if aerr != nil {
			return "", "", aerr
		}
		return acct, AccountDatabase, nil
	}
	if scanGOOS != "windows" && aerr == nil && !sameDir(h, acct) {
		return "", "", fmt.Errorf("ssh reports home %s but the account database gives %s", h, acct)
	}
	return h, ClientHome, nil
}

// sameDir reports whether a and b are one directory: the same file when
// both can be stat'ed, else samePath, which compares case-insensitively
// under the Windows rules (eqPath).
func sameDir(a, b string) bool {
	fa, err1 := os.Stat(a)
	fb, err2 := os.Stat(b)
	if err1 != nil || err2 != nil {
		return samePath(a, b)
	}
	return os.SameFile(fa, fb)
}

// clientHome asks the client which home directory it expands "~" with.
// `ssh -F none -G` reads no config file, and its userknownhostsfile line is
// the default "~/.ssh/known_hosts" expanded with getpwuid(getuid())->pw_dir
// (readconf.c, ssh.c, misc.c tilde_expand; docs/FACTS.md). With -v the run
// must report reading no file.
func clientHome(ctx context.Context, sshPath string) (string, error) {
	args := append([]string{"-F", "none"}, noCanonicalize...)
	o, e, err := runSSH(ctx, sshPath, append(args, "-v", "-G", placeholderA)...)
	if err != nil {
		return "", fmt.Errorf("ssh -F none -G: %w", err)
	}
	if rep := parseReadReport(string(e)); !rep.understood || len(rep.files) > 0 {
		return "", errors.New("ssh -F none -v -G: unexpected log")
	}
	kh, err := defaultKnownHosts(string(o))
	if err != nil {
		return "", fmt.Errorf("ssh -F none -G: %w", err)
	}
	local, ok := (&scanner{sshPath: sshPath}).localPath(kh)
	if !ok {
		return "", fmt.Errorf("ssh -F none -G: cannot map %s", kh)
	}
	norm := filepath.ToSlash(local)
	const suffix = "/.ssh/known_hosts"
	if scanGOOS == "windows" {
		norm = strings.ToLower(norm)
	}
	if !strings.HasSuffix(norm, suffix) || len(local) == len(suffix) {
		return "", fmt.Errorf("ssh -F none -G: userknownhostsfile %s is not ~/.ssh/known_hosts", kh)
	}
	home := filepath.Clean(local[:len(local)-len(suffix)])
	if fi, err := os.Stat(home); err != nil || !fi.IsDir() {
		return "", fmt.Errorf("ssh -F none -G: home %s from %s is not a directory", home, kh)
	}
	return home, nil
}

// defaultKnownHosts returns the first path of the userknownhostsfile line
// in `ssh -F none -G` output. ssh prints the default as two paths joined by
// one space, unquoted, so a home with a space in it splits on Fields
// (docs/FACTS.md "A home path with a space"). The value is taken as
// "A A2" when it has that form, else as one path when it has no space or
// tab; any other value is an error.
func defaultKnownHosts(out string) (string, error) {
	var value string
	seen := false
	for _, line := range strings.Split(out, "\n") {
		key, v, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok || !strings.EqualFold(key, "userknownhostsfile") {
			continue
		}
		if seen {
			return "", errors.New("ssh -G output lists userknownhostsfile more than once")
		}
		seen = true
		value = v
	}
	if !seen {
		return "", errors.New("no userknownhostsfile line")
	}
	value = strings.TrimSpace(value)
	if n := len(value) - 2; n > 0 && n%2 == 0 {
		if a := value[:n/2]; value == a+" "+a+"2" {
			return a, nil
		}
	}
	if value == "" || strings.ContainsAny(value, " \t") {
		return "", fmt.Errorf("userknownhostsfile %q is not in a form pqcheck reads", value)
	}
	return value, nil
}

func userConfigFrom(sc *scanner, rep readReport, homeOf func() (string, HowFound, error)) (UserConfigPath, error) {
	if !rep.understood {
		return UserConfigPath{}, fmt.Errorf("%w: `ssh -v -G` printed no line pqcheck recognises", errUserConfig)
	}
	if len(rep.files) > 0 && isUserConfigName(rep.files[0]) {
		p, ok := sc.localPath(rep.files[0])
		if !ok {
			return UserConfigPath{}, fmt.Errorf("%w: ssh reports reading %s, which pqcheck cannot map to a file", errUserConfig, rep.files[0])
		}
		return UserConfigPath{Path: p, How: Observed}, nil
	}
	home, how, err := homeOf()
	if err != nil {
		return UserConfigPath{}, fmt.Errorf("%w: %v", errUserConfig, err)
	}
	p := filepath.Join(home, ".ssh", "config")
	if _, err := os.Stat(p); err == nil {
		// The file exists, yet ssh did not read it first: ssh and pqcheck
		// disagree about the home directory.
		return UserConfigPath{}, fmt.Errorf("%w: %s exists but ssh does not report reading it", errUserConfig, p)
	}
	return UserConfigPath{Path: p, How: how}, nil
}

// isUserConfigName reports whether p ends in .ssh/config, with either
// separator on Windows.
func isUserConfigName(p string) bool {
	if scanGOOS == "windows" {
		p = strings.ReplaceAll(p, `\`, "/")
		p = strings.ToLower(p)
	}
	return strings.HasSuffix(p, "/.ssh/config")
}
