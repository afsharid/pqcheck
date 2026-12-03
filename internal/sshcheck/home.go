package sshcheck

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// lookupAccountHome returns the current account's home directory from the
// account database, never from $HOME: OpenSSH takes the user config from
// getpwuid(getuid())->pw_dir (ssh.c), Win32-OpenSSH from the registry's
// ProfileList ProfileImagePath (pwd.c). user.LookupId reads the same
// sources (docs/FACTS.md). user.Current is not used: without cgo on Linux
// it falls back to $HOME when /etc/passwd has no entry (lookup_stubs.go).
// Tests replace it.
var lookupAccountHome = func() (string, error) {
	var uid string
	if runtime.GOOS == "windows" {
		u, err := user.Current()
		if err != nil {
			return "", fmt.Errorf("account database: %w", err)
		}
		uid = u.Uid
	} else {
		uid = strconv.Itoa(os.Getuid())
	}
	u, err := user.LookupId(uid)
	if err != nil {
		return "", fmt.Errorf("account database: %w", err)
	}
	// Go does not expand a REG_EXPAND_SZ value; Win32-OpenSSH does.
	if u.HomeDir == "" || !filepath.IsAbs(u.HomeDir) || strings.Contains(u.HomeDir, "%") {
		return "", fmt.Errorf("account database gives home directory %q, which pqcheck does not use", u.HomeDir)
	}
	return u.HomeDir, nil
}
