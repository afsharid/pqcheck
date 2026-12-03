// Package gpgcheck reports whether the user's own GnuPG encryption keys
// are post-quantum hybrid ones. It lists public keys only, with options
// observed to write no file and start no process, and decides which keys
// are the user's own by the names of the files in private-keys-v1.d; no
// secret key is read and gpg-agent is not started.
package gpgcheck

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/guide"
	"github.com/afsharid/pqcheck/internal/machine"
	"github.com/afsharid/pqcheck/internal/regfile"
)

// ID and Title of the finding this package returns.
const (
	ID    = "files.gnupg"
	Title = "GnuPG encryption key type"
)

const guideName = "gnupg"

// Kinds of public-key algorithm.
const (
	hybrid    = "hybrid"
	classical = "classical"
)

// algorithms is the table of OpenPGP public-key algorithm IDs pqcheck
// judges, from common/openpgpdefs.h (docs/FACTS.md, "GnuPG"). Every other
// ID is unknown.
var algorithms = map[int]struct{ name, kind string }{
	1:  {"RSA", classical},
	2:  {"RSA (encrypt only)", classical},
	8:  {"Kyber composite (ML-KEM + ECC)", hybrid},
	16: {"ElGamal (encrypt only)", classical},
	18: {"ECDH", classical},
	20: {"ElGamal", classical},
	25: {"X25519", classical},
	35: {"ML-KEM-768 + X25519", hybrid},
	36: {"ML-KEM-1024 + X448", hybrid},
	37: {"ML-KEM-768 + ECDH P-384", hybrid},
	38: {"ML-KEM-1024 + ECDH P-521", hybrid},
	39: {"ML-KEM-768 + ECDH brainpoolP384r1", hybrid},
	40: {"ML-KEM-1024 + ECDH brainpoolP512r1", hybrid},
}

// observed lists the GnuPG release families whose key listing with
// listArgs was observed to write no file and leave no process
// (docs/FACTS.md, "GnuPG"). Any other family is not listed.
var observed = map[string]bool{"2.2": true, "2.4": true, "2.5": true}

// skipValidity are the field 2 values of a key that cannot be used:
// revoked, expired, disabled, invalid, not valid (DETAILS).
const skipValidity = "redin"

// listArgs is the only key listing pqcheck runs. --no-autostart keeps
// gpg-agent and keyboxd from starting, --lock-never makes no lock file,
// and --trust-model always with --no-auto-check-trustdb leaves trustdb.gpg
// alone.
func listArgs(home string) []string {
	return []string{
		"--homedir", home, "--no-options", "--batch", "--no-tty", "--no-autostart",
		"--lock-never", "--no-auto-check-trustdb", "--trust-model", "always",
		"--no-default-keyring", "--keyring", filepath.Join(home, "pubring.kbx"),
		"--with-colons", "--with-keygrip", "--list-keys",
	}
}

var errRefused = errors.New("gpgcheck: command not on the read-only list")

// run allows `<gpg> --version` and `<gpg> listArgs(home)` for an absolute
// home, nothing else.
func run(ctx context.Context, s machine.System, bin string, args ...string) ([]byte, error) {
	base := strings.ToLower(bin[strings.LastIndexAny(bin, `/\`)+1:])
	if base != "gpg" && base != "gpg.exe" {
		return nil, errRefused
	}
	ok := len(args) == 1 && args[0] == "--version"
	if !ok && len(args) > 1 && args[0] == "--homedir" && filepath.IsAbs(args[1]) {
		ok = strings.Join(args, "\x00") == strings.Join(listArgs(args[1]), "\x00")
	}
	if !ok {
		return nil, errRefused
	}
	return s.Run(ctx, bin, args...)
}

const limits = "pqcheck lists public keys only and counts a key as your own when a file for each of its keygrips is in private-keys-v1.d; " +
	"it does not see which key the people who write to you pick, and messages already encrypted to a classical key stay exposed."

var (
	versionRe = regexp.MustCompile(`^gpg \(GnuPG[^)]*\) ([0-9]+)\.([0-9]+)\.([0-9]+)`)
	gripRe    = regexp.MustCompile(`^[0-9A-F]{40}$`)
	curveRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,40}$`)
)

// Audit returns one finding.
func Audit(ctx context.Context, s machine.System) []finding.Finding {
	f := finding.Finding{ID: ID, Title: Title, Status: finding.Unknown}
	var notes []string
	unknown := func(why string) []finding.Finding {
		f.Detail = strings.Join(append(notes, why), "; ") + ". " + limits
		f.Fix = guide.Fix("check your GnuPG encryption keys by hand", guideName)
		return []finding.Finding{f}
	}

	bins := machine.Executables(s, "gpg", 4)
	if len(bins) == 0 {
		return unknown("no gpg executable on PATH")
	}
	family := ""
	for i, b := range bins {
		v := "version not read"
		if out, err := run(ctx, s, b, "--version"); err == nil {
			line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
			if m := versionRe.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
				v = m[1] + "." + m[2] + "." + m[3]
				if i == 0 {
					family = m[1] + "." + m[2]
				}
			}
		}
		if i == 0 {
			f.Client, f.Version = b, v
		} else {
			notes = append(notes, fmt.Sprintf("also on PATH: %s (%s)", b, v))
		}
	}
	gpg := bins[0]

	if s.GOOS == "windows" {
		return unknown(`pqcheck does not list GnuPG keys on Windows (home %APPDATA%\gnupg)`)
	}
	if family == "" {
		return unknown("the version of " + gpg + " was not read")
	}
	if !observed[family] {
		return unknown(fmt.Sprintf("the key listing of GnuPG %s was not observed to write nothing, so pqcheck does not run it", f.Version))
	}
	home, err := homeDir(s)
	if err != nil {
		return unknown(err.Error())
	}
	local := s.Path(home)
	if fi, err := os.Stat(local); err != nil || !fi.IsDir() {
		return unknown("no GnuPG home at " + home)
	}
	if keyboxd(local) {
		return unknown("the keys in " + home + " are kept by keyboxd (use-keyboxd in common.conf), which pqcheck does not start")
	}
	if fi, err := os.Stat(filepath.Join(local, "pubring.kbx")); err != nil || !fi.Mode().IsRegular() {
		return unknown("no regular file " + filepath.Join(home, "pubring.kbx"))
	}
	out, err := run(ctx, s, gpg, listArgs(local)...)
	if err != nil {
		return unknown("gpg could not list the keys")
	}
	keys, err := parse(out)
	if err != nil {
		return unknown("the key listing was not understood: " + err.Error())
	}

	byName := map[string]int{}
	var nClassical, nHybrid, nOther, nNotOwn, nUnusable int
	for _, k := range keys {
		if !k.encrypts {
			continue
		}
		switch {
		case k.unusable:
			nUnusable++
			continue
		case !own(local, k.grips):
			nNotOwn++
			continue
		}
		a, ok := algorithms[k.algo]
		name := a.name
		if !ok {
			name = fmt.Sprintf("algorithm %d", k.algo)
		}
		if k.curve != "" {
			name += " (" + k.curve + ")"
		}
		byName[name]++
		switch a.kind {
		case classical:
			nClassical++
		case hybrid:
			nHybrid++
		default:
			nOther++
		}
	}
	var names []string
	for n := range byName {
		names = append(names, fmt.Sprintf("%d %s", byName[n], n))
	}
	sort.Strings(names)
	ev := fmt.Sprintf("%s: %d own usable encryption keys", home, nClassical+nHybrid+nOther)
	if len(names) > 0 {
		ev += ": " + strings.Join(names, ", ")
	}
	notes = append(notes, fmt.Sprintf("not counted: %d encryption keys of others, %d revoked, expired or disabled", nNotOwn, nUnusable))

	switch {
	case nClassical > 0:
		f.Status, f.Evidence = finding.Unprotected, ev
		f.Fix = guide.Fix("add a post-quantum encryption subkey with GnuPG 2.5 or later and retire the classical ones", guideName)
	case nHybrid > 0 && nOther == 0:
		f.Status, f.Evidence = finding.Protected, ev
	default:
		return unknown(ev)
	}
	f.Detail = strings.Join(notes, "; ") + ". " + limits
	return []finding.Finding{f}
}

// homeDir is GNUPGHOME when it is absolute, else ~/.gnupg. A relative
// GNUPGHOME is not followed: pqcheck does not know the directory gpg
// would resolve it from.
func homeDir(s machine.System) (string, error) {
	switch v := s.Getenv("GNUPGHOME"); {
	case v == "":
		return filepath.Join(s.Home, ".gnupg"), nil
	case machine.IsAbs(s, v):
		return v, nil
	}
	return "", errors.New("GNUPGHOME is not an absolute path")
}

// keyboxd reports whether common.conf in home turns on use-keyboxd.
func keyboxd(home string) bool {
	data, err := regfile.ReadFile(filepath.Join(home, "common.conf"), 1<<16)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Fields(line); len(f) > 0 && f[0] == "use-keyboxd" {
			return true
		}
	}
	return false
}

// own reports whether a file for every keygrip is in private-keys-v1.d.
// Only the file's presence is checked; it is not opened.
func own(home string, grips []string) bool {
	if len(grips) == 0 {
		return false
	}
	for _, g := range grips {
		fi, err := os.Lstat(filepath.Join(home, "private-keys-v1.d", g+".key"))
		if err != nil || !fi.Mode().IsRegular() {
			return false
		}
	}
	return true
}

// key is one pub or sub record with the grp record that follows it.
type key struct {
	algo     int
	curve    string
	encrypts bool // lowercase e in field 12: this key may encrypt
	unusable bool // it, or its primary key, is revoked, expired or disabled
	grips    []string
}

// parse reads the pub, sub and grp records of a --with-colons listing.
// User IDs and every other record are ignored.
func parse(out []byte) ([]key, error) {
	var keys []key
	var cur *key
	primaryUnusable := false
	for _, line := range strings.Split(string(out), "\n") {
		fs := strings.Split(strings.TrimRight(line, "\r"), ":")
		switch fs[0] {
		case "pub", "sub":
			if cur != nil && cur.grips == nil {
				return nil, errors.New("a key has no keygrip")
			}
			if len(fs) < 17 {
				return nil, errors.New("a key record has too few fields")
			}
			algo, err := strconv.Atoi(fs[3])
			if err != nil {
				return nil, errors.New("a key record has no algorithm number")
			}
			k := key{algo: algo, encrypts: strings.Contains(fs[11], "e")}
			k.unusable = len(fs[1]) == 1 && strings.Contains(skipValidity, fs[1])
			if fs[0] == "pub" {
				k.unusable = k.unusable || strings.Contains(fs[11], "D")
				primaryUnusable = k.unusable
			} else {
				k.unusable = k.unusable || primaryUnusable
			}
			if fs[16] != "" {
				k.curve = "?"
				if curveRe.MatchString(fs[16]) {
					k.curve = fs[16]
				}
			}
			keys = append(keys, k)
			cur = &keys[len(keys)-1]
		case "grp":
			if cur == nil || cur.grips != nil || len(fs) < 10 {
				return nil, errors.New("a keygrip record is out of place")
			}
			for _, g := range strings.Split(fs[9], ",") {
				if !gripRe.MatchString(g) {
					return nil, errors.New("a keygrip is not 40 hex digits")
				}
				cur.grips = append(cur.grips, g)
			}
		}
	}
	if cur != nil && cur.grips == nil {
		return nil, errors.New("a key has no keygrip")
	}
	return keys, nil
}
