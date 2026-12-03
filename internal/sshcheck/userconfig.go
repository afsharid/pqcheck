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
	return userConfigFrom(sc, parseReadReport(string(e)))
}

func userConfigFrom(sc *scanner, rep readReport) (UserConfigPath, error) {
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
	home, err := lookupAccountHome()
	if err != nil {
		return UserConfigPath{}, fmt.Errorf("%w: %v", errUserConfig, err)
	}
	p := filepath.Join(home, ".ssh", "config")
	if _, err := os.Stat(p); err == nil {
		// The file exists, yet ssh did not read it first: ssh and the
		// account database disagree.
		return UserConfigPath{}, fmt.Errorf("%w: %s exists but ssh does not report reading it", errUserConfig, p)
	}
	return UserConfigPath{Path: p, How: AccountDatabase}, nil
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
