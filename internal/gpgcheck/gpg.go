// Package gpgcheck reports whether the user's own GnuPG encryption keys
// are post-quantum hybrid ones. It lists public keys only, with options
// observed to write no file and start no process, and decides which
// certificates are the user's own by the names of the files in
// private-keys-v1.d; no secret key is read and gpg-agent is not started.
package gpgcheck

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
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
// ID is unknown, including 26 (X448), which openpgpdefs.h does not list.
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

const limits = "pqcheck lists public keys only, counts a certificate as your own when private-keys-v1.d has a file for any keygrip of any of its keys, " +
	"and then judges every usable encryption key in it, with or without a secret key file here; " +
	"it does not see which key the people who write to you pick, and messages already encrypted to a classical key stay exposed."

var (
	// versionRe takes only the first line GnuPG's own builds print. A
	// renamed build ("gpg (GnuPG/MacGPG2) 2.2.41") or a suffix is not the
	// release the listing was observed with, so its keys are not listed.
	versionRe = regexp.MustCompile(`^gpg \(GnuPG\) ([0-9]+)\.([0-9]+)\.([0-9]+)$`)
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
		f.Absent = absent(s)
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
	if why := keyboxd(local, home); why != "" {
		return unknown(why)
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

	// A certificate is the user's own when any keygrip of any of its keys
	// has a file; every grip is checked, so the order of the listing does
	// not change the result.
	// A name whose link has no target also makes the certificate the
	// user's own, but pqcheck cannot tell what it pointed to, so it never
	// supports protected.
	whole := make([]bool, len(keys)) // a file for every keygrip of the key
	mine := map[int]bool{}
	errs := map[string]bool{}
	dangling := false
	for i, k := range keys {
		n, d := secretFiles(local, k.grips, errs)
		whole[i] = n == len(k.grips)
		if n > 0 || d {
			mine[k.cert] = true
		}
		dangling = dangling || d
	}
	if len(errs) > 0 {
		var why []string
		for e := range errs {
			why = append(why, e)
		}
		sort.Strings(why)
		return unknown(strings.Join(why, "; "))
	}

	byName := map[string]int{}
	var nClassical, nHybrid, nOther, nNotOwn, nUnusable, nNoFile int
	for i, k := range keys {
		if !k.encrypts {
			continue
		}
		if k.unusable {
			nUnusable++
			continue
		}
		if !mine[k.cert] {
			nNotOwn++
			continue
		}
		if !whole[i] {
			nNoFile++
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
	if n := nClassical + nHybrid + nOther; n > 0 {
		notes = append(notes, fmt.Sprintf("%d of the %d own usable encryption keys without a secret key file here", nNoFile, n))
	}
	notes = append(notes, fmt.Sprintf("not counted: %d encryption keys in certificates with no secret key file here (others' keys), %d revoked, expired or disabled", nNotOwn, nUnusable))
	if dangling {
		notes = append(notes, danglingNote)
	}

	switch {
	case nClassical > 0:
		f.Status, f.Evidence = finding.Unprotected, ev
		f.Fix = guide.Fix("add a post-quantum encryption subkey with GnuPG 2.5 or later and retire the classical ones", guideName)
	case dangling:
		return unknown(ev)
	case nHybrid > 0 && nOther == 0:
		f.Status, f.Evidence = finding.Protected, ev
	default:
		return unknown(ev)
	}
	f.Detail = strings.Join(notes, "; ") + ". " + limits
	return []finding.Finding{f}
}

// homeDir is GNUPGHOME when it is absolute, else ~/.gnupg under an
// absolute home (machine.HomeDir). A relative GNUPGHOME or home is not
// followed: pqcheck does not know the directory gpg would resolve it from.
func homeDir(s machine.System) (string, error) {
	switch v := s.Getenv("GNUPGHOME"); {
	case v == "":
		h, err := machine.HomeDir(s)
		if err != nil {
			return "", err
		}
		return filepath.Join(h, ".gnupg"), nil
	case machine.IsAbs(s, v):
		return v, nil
	}
	return "", errors.New("GNUPGHOME is not an absolute path")
}

// regHomeDirs are the registry places gpg on Windows reads its HomeDir
// value from when GNUPGHOME is empty: HKCU first, then HKLM, the latter in
// the 64-bit and the 32-bit view (docs/FACTS.md, "Absent items").
var regHomeDirs = []string{
	`HKCU\Software\GNU\GnuPG`,
	`HKLM\SOFTWARE\GNU\GnuPG`,
	`HKLM\SOFTWARE\WOW6432Node\GNU\GnuPG`,
}

// absent reports a clean "GnuPG is not installed": no gpg and no gpg2 in
// any PATH entry (machine.AbsentOnPath) and the GnuPG home gpg would use
// is Missing. That home is GNUPGHOME when set; otherwise ~/.gnupg, or on
// Windows %APPDATA%\gnupg with no registry HomeDir value. A home that
// cannot be resolved (unset, relative or network), a stat or registry
// error other than "does not exist" or no registry reader is no
// observation, so the finding stays counted. Only the home itself is
// stat'ed; nothing inside it is read.
func absent(s machine.System) bool {
	if !machine.AbsentOnPath(s, "gpg") || !machine.AbsentOnPath(s, "gpg2") {
		return false
	}
	// base is checked as written; leaf is joined only when mapping onto
	// s.Path, so a host separator never reaches IsAbs or IsNetwork.
	base, leaf := s.Getenv("GNUPGHOME"), ""
	if base == "" && s.GOOS == "windows" {
		if s.RegRead == nil {
			return false
		}
		for _, k := range regHomeDirs {
			if _, err := s.RegRead(k, "HomeDir"); !errors.Is(err, fs.ErrNotExist) {
				return false
			}
		}
		base, leaf = s.Getenv("APPDATA"), "gnupg"
	} else if base == "" {
		h, err := machine.HomeDir(s)
		if err != nil {
			return false
		}
		base, leaf = h, ".gnupg"
	}
	if base == "" || machine.IsNetwork(s, base) || !machine.IsAbs(s, base) {
		return false
	}
	return machine.Missing(s.Path(base, leaf))
}

// keyboxd returns why the keys in home may be kept by keyboxd, or "".
// pubring.kbx is listed only when keyboxd is ruled out: common.conf is
// missing or has no use-keyboxd line, and there is no keyboxd database
// public-keys.d/pubring.db. Any other read or stat error is not taken as
// "no keyboxd" (docs/FACTS.md, "GnuPG"). shown is home as the user wrote it.
func keyboxd(home, shown string) string {
	conf := filepath.Join(shown, "common.conf")
	data, err := regfile.ReadFile(filepath.Join(home, "common.conf"), 1<<16)
	switch {
	case err == nil:
		for _, line := range strings.Split(string(data), "\n") {
			if f := strings.Fields(line); len(f) > 0 && f[0] == "use-keyboxd" {
				return "the keys in " + shown + " are kept by keyboxd (use-keyboxd in common.conf), which pqcheck does not start"
			}
		}
	case !errors.Is(err, fs.ErrNotExist):
		return conf + " could not be read, so pqcheck cannot rule out keyboxd"
	}
	db := filepath.Join("public-keys.d", "pubring.db")
	switch _, err := os.Lstat(filepath.Join(home, db)); {
	case err == nil:
		return "a keyboxd database " + filepath.Join(shown, db) + " is in the GnuPG home, so the keys may be kept by keyboxd, which pqcheck does not start"
	case !errors.Is(err, fs.ErrNotExist):
		return filepath.Join(shown, db) + " could not be checked, so pqcheck cannot rule out keyboxd"
	}
	return ""
}

// danglingNote says why a name in private-keys-v1.d keeps the finding
// from protected.
const danglingNote = "a name in private-keys-v1.d is a link with no target, so pqcheck cannot tell which key it stood for and does not report protected"

// secretFiles counts the keygrips that have a regular file in
// private-keys-v1.d. Every name is followed through symlinks and checked;
// no file is opened. A missing name is not counted. A link with no target
// is not counted either, but sets dangling. A name that is not a regular
// file, or one that cannot be checked, goes into errs, since pqcheck then
// cannot tell.
func secretFiles(home string, grips []string, errs map[string]bool) (n int, dangling bool) {
	for _, g := range grips {
		name := filepath.Join(home, "private-keys-v1.d", g+".key")
		fi, err := os.Stat(name)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			switch _, err := os.Lstat(name); {
			case err == nil:
				dangling = true
			case !errors.Is(err, fs.ErrNotExist):
				errs["a file in private-keys-v1.d could not be checked"] = true
			}
		case err != nil:
			errs["a file in private-keys-v1.d could not be checked"] = true
		case !fi.Mode().IsRegular():
			errs["a name in private-keys-v1.d is not a regular file"] = true
		default:
			n++
		}
	}
	return n, dangling
}

// key is one pub or sub record with the grp record that follows it.
type key struct {
	cert     int // index of the certificate: its pub and the subs up to the next pub
	algo     int
	curve    string
	encrypts bool // lowercase e in field 12: this key may encrypt
	unusable bool // it, or its primary key, is revoked, expired or disabled
	grips    []string
}

// parse reads the pub, sub and grp records of a --with-colons listing.
// A pub and the sub records up to the next pub are one certificate; a sub
// before any pub is an error. User IDs and every other record are ignored.
func parse(out []byte) ([]key, error) {
	var keys []key
	var cur *key
	cert := -1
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
			if fs[0] == "pub" {
				cert++
			} else if cert < 0 {
				return nil, errors.New("a subkey comes before any primary key")
			}
			k := key{cert: cert, algo: algo, encrypts: strings.Contains(fs[11], "e")}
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
