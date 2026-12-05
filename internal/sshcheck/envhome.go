package sshcheck

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// envHome returns the home directory the environment names and the name of
// the variable it came from: $HOME when it is non-empty; on Windows,
// %USERPROFILE% when HOME is empty. The name is "" when neither is set.
func envHome() (home, name string) {
	if h := os.Getenv("HOME"); h != "" {
		return h, "HOME"
	}
	if scanGOOS == "windows" {
		if h := os.Getenv("USERPROFILE"); h != "" {
			return h, "USERPROFILE"
		}
	}
	return "", ""
}

// homeMismatch returns a message when fix must not show, write or restore
// the user configs at paths: the environment home is empty or relative, or
// it is not the directory above .ssh of every one of them. ssh takes the
// user config from the account database, not from $HOME, so a user who
// moved $HOME (to test, say) would otherwise see pqcheck change the real
// file (docs/FACTS.md). The message names both homes and what to do.
func homeMismatch(paths []string) string {
	env, name := envHome()
	vars, unset := "HOME", "HOME is not set"
	if scanGOOS == "windows" {
		vars, unset = "HOME and USERPROFILE", "HOME and USERPROFILE are not set"
	}
	var homes, all []string
	for _, p := range paths {
		if p == "" {
			continue
		}
		h := filepath.Dir(filepath.Dir(p))
		if !slices.ContainsFunc(all, func(o string) bool { return sameDir(o, h) }) {
			all = append(all, h)
		}
		if env == "" || !filepath.IsAbs(env) || !sameDir(env, h) {
			homes = append(homes, h)
		}
	}
	var what string
	switch {
	case env == "":
		what = unset
	case !filepath.IsAbs(env):
		what = fmt.Sprintf("%s is the relative path %s", name, env)
	case len(homes) > 0:
		what = fmt.Sprintf("%s is %s", name, env)
	default:
		return ""
	}
	msg := "refused: " + what
	if len(homes) > 0 {
		var files []string
		for _, h := range homes {
			files = append(files, filepath.Join(h, ".ssh", "config"))
		}
		msg += fmt.Sprintf(", but ssh reports the home %s (user config %s)", strings.Join(homes, ", "), strings.Join(files, ", "))
	}
	target := "the home ssh reports"
	if len(homes) == 1 {
		target = homes[0]
	}
	msg += "; ssh takes its home from the account database, not from " + vars + ". " +
		"pqcheck shows, writes and restores nothing while the two differ. "
	if len(all) > 1 {
		// No one HOME fits every client: only --ssh is a way out.
		return msg + "The clients report more than one home (" + strings.Join(all, ", ") + "), and HOME can name only one: " +
			"run pqcheck fix (and --apply, --undo) with --ssh <path> for one client, with HOME set to the home that client reports; to leave the files alone, do nothing."
	}
	return msg + "To let pqcheck change that file, run it again with HOME set to " + target + "; to leave the file alone, do nothing."
}
