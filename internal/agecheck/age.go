// Package agecheck reports whether the age identities kept where SOPS and
// passage read them by default are post-quantum hybrid ones. Each file is
// read whole (up to 1 MiB) into memory, only how each line starts is used,
// and no line text is kept; no key material leaves this package.
package agecheck

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/guide"
	"github.com/afsharid/pqcheck/internal/machine"
	"github.com/afsharid/pqcheck/internal/regfile"
)

// ID and Title of the finding this package returns.
const (
	ID    = "files.age"
	Title = "age identity key type"
)

const guideName = "age"

// Identity kinds, by the prefix age itself tests (cmd/age/parse.go
// parseIdentity; C2SP age.md; docs/FACTS.md, "age").
const (
	hybrid = "post-quantum hybrid (ML-KEM-768 + X25519)"
	x25519 = "X25519"
	plugin = "plugin"
)

// prefixes maps the start of an identity line to its kind. age compares
// them case-sensitively, so a lowercase line is not one of them.
var prefixes = []struct{ prefix, kind string }{
	{"AGE-SECRET-KEY-PQ-1", hybrid},
	{"AGE-SECRET-KEY-1", x25519},
	{"AGE-PLUGIN-", plugin},
}

// Headers of a file age treats as an encrypted identity file
// (cmd/age/parse.go parseIdentitiesFile), and of a PEM file it treats as
// an SSH key.
const (
	encryptedPrefix = "age-encryption"
	armorHeader     = "-----BEGIN AGE ENCRYPTED FILE-----"
	pemPrefix       = "-----BEGIN"
)

// maxFile bounds an identity file read; a larger one is not judged.
const maxFile = 1 << 20

// maxClients bounds how many age executables are asked for a version.
const maxClients = 4

// location is one identity file a tool reads by default. path returns
// the file on s, or a reason it has none.
type location struct {
	tool string
	path func(s machine.System) (string, error)
}

// locations is the table of default identity files, each with its primary
// source in docs/FACTS.md, "age". age itself has no default identity file.
var locations = []location{
	// SOPS, age/keysource.go: SOPS_AGE_KEY_FILE.
	{"SOPS (SOPS_AGE_KEY_FILE)", func(s machine.System) (string, error) {
		return envFile(s, "SOPS_AGE_KEY_FILE", "")
	}},
	// SOPS, age/keysource.go: getUserConfigDir() + "sops/age/keys.txt".
	{"SOPS (default keys.txt)", func(s machine.System) (string, error) {
		dir, err := userConfigDir(s)
		if err != nil {
			return "", err
		}
		return filepath.Join(dir, "sops", "age", "keys.txt"), nil
	}},
	// passage, src/password-store.sh:
	// IDENTITIES_FILE="${PASSAGE_IDENTITIES_FILE:-$HOME/.passage/identities}".
	{"passage", func(s machine.System) (string, error) {
		def, err := inHome(s, ".passage", "identities")
		if err != nil && s.Getenv("PASSAGE_IDENTITIES_FILE") == "" {
			return "", err
		}
		return envFile(s, "PASSAGE_IDENTITIES_FILE", def)
	}},
}

// unread lists, one table per tool, the environment variables that, when
// not empty, make the tool take identities, recipients or the age program
// from a place pqcheck does not read. Only whether each is empty is looked
// at; its value goes into no output. Sources in docs/FACTS.md, "age".
var unread = []struct {
	tool string
	env  []string
}{
	// SOPS v3.13.3, age/keysource.go L29-L48.
	{"SOPS", []string{"SOPS_AGE_KEY", "SOPS_AGE_KEY_CMD", "SOPS_AGE_SSH_PRIVATE_KEY_FILE", "SOPS_AGE_SSH_PRIVATE_KEY_CMD"}},
	// passage 4e4c5ae, src/password-store.sh L9, L58-L61, L63-L68.
	{"passage", []string{"PASSAGE_AGE", "PASSAGE_RECIPIENTS_FILE", "PASSAGE_RECIPIENTS"}},
}

// passageRecipients is the file passage encrypts to, in place of the
// identities file, when it is found in a store directory
// (src/password-store.sh set_age_recipients).
const passageRecipients = ".age-recipients"

// passageStore follows passage's PREFIX="${PASSAGE_DIR:-$HOME/.passage/store}",
// with envFile's rules for the variable.
func passageStore(s machine.System) (string, error) {
	def, err := inHome(s, ".passage", "store")
	if err != nil && s.Getenv("PASSAGE_DIR") == "" {
		return "", err
	}
	return envFile(s, "PASSAGE_DIR", def)
}

// unreadSources returns why a tool may use keys pqcheck did not judge: a
// variable of the unread table that is set, and a .age-recipients at the
// passage store root, which is only stat'ed, never opened. A store root
// that cannot be determined is such a reason too.
func unreadSources(s machine.System) []string {
	var out []string
	for _, t := range unread {
		for _, env := range t.env {
			if s.Getenv(env) != "" {
				out = append(out, t.tool+": "+env+" is set; pqcheck does not read it")
			}
		}
	}
	store, err := passageStore(s)
	if err != nil {
		return append(out, "passage: the store directory cannot be determined ("+err.Error()+"), so a "+passageRecipients+" there is not ruled out")
	}
	p := filepath.Join(store, passageRecipients)
	switch _, err := os.Lstat(s.Path(p)); {
	case err == nil:
		out = append(out, "passage: "+p+" exists; passage encrypts to the recipients it lists, which pqcheck does not read")
	case !errors.Is(err, os.ErrNotExist):
		out = append(out, fmt.Sprintf("passage: %s could not be checked (%s)", p, reason(err)))
	}
	return out
}

// errNotSet says a location has no file: its variable is unset and it has
// no default. Every other error from a location is a file pqcheck did not
// read, so the finding cannot be protected.
var errNotSet = errors.New("not set")

// envFile returns the absolute file named by env, else def. A relative
// value is refused, since pqcheck does not know the tool's directory, and
// so is a network path on Windows (machine.IsNetwork), which audit does not
// open.
func envFile(s machine.System, env, def string) (string, error) {
	v := s.Getenv(env)
	switch {
	case v == "" && def == "":
		return "", fmt.Errorf("%s is %w", env, errNotSet)
	case v == "":
		return def, nil
	case machine.IsNetwork(s, v):
		return "", fmt.Errorf("%s (%s) is a network path, which audit does not open", env, v)
	case !machine.IsAbs(s, v):
		return "", fmt.Errorf("%s is not an absolute path", env)
	}
	return v, nil
}

// inHome joins elem to the home directory, unless the home is empty,
// relative or a network path (machine.HomeDir).
func inHome(s machine.System, elem ...string) (string, error) {
	home, err := machine.HomeDir(s)
	if err != nil {
		return "", err
	}
	return filepath.Join(append([]string{home}, elem...)...), nil
}

// userConfigDir follows SOPS's getUserConfigDir: XDG_CONFIG_HOME on macOS
// when set, else Go's os.UserConfigDir rules for s.GOOS. A default under
// a home directory that is not usable is an error when the variable is
// unset.
func userConfigDir(s machine.System) (string, error) {
	if s.GOOS == "windows" {
		return envFile(s, "APPDATA", "")
	}
	sub := []string{".config"}
	if s.GOOS == "darwin" {
		sub = []string{"Library", "Application Support"}
	}
	def, err := inHome(s, sub...)
	if err != nil && s.Getenv("XDG_CONFIG_HOME") == "" {
		return "", err
	}
	return envFile(s, "XDG_CONFIG_HOME", def)
}

// limits is said in every finding's Detail.
const limits = "pqcheck reads the identity files SOPS and passage use by default (each up to 1 MiB, into memory only), " +
	"judges each line by how it starts and keeps no line text; " +
	"identities kept elsewhere or inside a plugin or hardware token are not seen; " +
	"SOPS_AGE_KEY, SOPS_AGE_KEY_CMD, SOPS_AGE_SSH_PRIVATE_KEY_FILE, SOPS_AGE_SSH_PRIVATE_KEY_CMD, " +
	"PASSAGE_AGE, PASSAGE_RECIPIENTS_FILE and PASSAGE_RECIPIENTS are only checked for being set, and a set one rules out protected; " +
	"the SSH keys SOPS also tries (~/.ssh/id_ed25519, ~/.ssh/id_rsa) are not looked at; " +
	"a passage .age-recipients is looked for only at the store root, not in its subdirectories; " +
	"and files already encrypted to an X25519 recipient stay exposed until they are re-encrypted."

var errRefused = errors.New("agecheck: command not on the read-only list")

// run allows exactly `<age> --version`, which prints the version and
// returns before reading any file (cmd/age/age.go). bin comes from
// machine.Executables; the runner itself refuses a relative name.
func run(ctx context.Context, s machine.System, bin string, args ...string) ([]byte, error) {
	if len(args) != 1 || args[0] != "--version" {
		return nil, errRefused
	}
	base := strings.ToLower(bin[strings.LastIndexAny(bin, `/\`)+1:])
	if base != "age" && base != "age.exe" {
		return nil, errRefused
	}
	return s.Run(ctx, bin, args...)
}

// counts holds what one identity file held.
type counts struct {
	by    map[string]int
	other int
}

func (c counts) total() int {
	n := c.other
	for _, v := range c.by {
		n += v
	}
	return n
}

func (c counts) String() string {
	var parts []string
	for _, p := range prefixes {
		if n := c.by[p.kind]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, p.kind))
		}
	}
	if c.other > 0 {
		parts = append(parts, fmt.Sprintf("%d of another type", c.other))
	}
	return fmt.Sprintf("%d identities: %s", c.total(), strings.Join(parts, ", "))
}

// classify counts the identity lines of data by prefix. It skips blank
// lines and lines starting with "#", as age does. Nothing of a line other
// than which prefix it starts with is kept.
func classify(data []byte) counts {
	c := counts{by: map[string]int{}}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		kind := ""
		for _, p := range prefixes {
			if strings.HasPrefix(line, p.prefix) {
				kind = p.kind
				break
			}
		}
		if kind == "" {
			c.other++
			continue
		}
		c.by[kind]++
	}
	return c
}

// Audit returns one finding.
func Audit(ctx context.Context, s machine.System) []finding.Finding {
	f := finding.Finding{ID: ID, Title: Title, Status: finding.Unknown}
	var notes []string
	bins := machine.Executables(s, "age", maxClients)
	for i, b := range bins {
		v := "version not read"
		if out, err := run(ctx, s, b, "--version"); err == nil {
			v = firstLine(out)
		}
		if i == 0 {
			f.Client, f.Version = b, v
		} else {
			notes = append(notes, fmt.Sprintf("also on PATH: %s (%s)", b, v))
		}
	}
	if len(bins) == 0 {
		notes = append(notes, "no age executable on PATH")
	}

	var seen []string   // evidence per file read
	var blocks []string // why a file was not judged
	empty := 0          // files read that hold no identity
	total := counts{by: map[string]int{}}
	done := readSet{paths: map[string]bool{}}
	for _, l := range locations {
		p, err := l.path(s)
		switch {
		case errors.Is(err, errNotSet):
			notes = append(notes, l.tool+": "+err.Error())
			continue
		case err != nil:
			blocks = append(blocks, l.tool+": "+err.Error())
			continue
		}
		if !done.add(s.Path(p)) {
			continue
		}
		data, err := regfile.ReadFile(s.Path(p), maxFile)
		switch {
		case errors.Is(err, os.ErrNotExist):
			notes = append(notes, l.tool+": no "+p)
			continue
		case err != nil:
			blocks = append(blocks, fmt.Sprintf("%s: %s could not be read (%s)", l.tool, p, reason(err)))
			continue
		}
		head := bytes.TrimSpace(data[:min(len(data), 1024+len(armorHeader))])
		switch {
		case bytes.HasPrefix(data, []byte(encryptedPrefix)) || bytes.HasPrefix(head, []byte(armorHeader)):
			blocks = append(blocks, fmt.Sprintf("%s: %s is an encrypted identity file, which pqcheck does not open", l.tool, p))
			continue
		case bytes.HasPrefix(head, []byte(pemPrefix)):
			blocks = append(blocks, fmt.Sprintf("%s: %s is a PEM file (an SSH key), not judged", l.tool, p))
			continue
		}
		c := classify(data)
		if c.total() == 0 {
			notes = append(notes, l.tool+": "+p+" holds no identity")
			empty++
			continue
		}
		seen = append(seen, fmt.Sprintf("%s: %s", p, c))
		for k, v := range c.by {
			total.by[k] += v
		}
		total.other += c.other
	}

	blocks = append(blocks, unreadSources(s)...)
	parts := append(blocks, notes...)
	switch {
	case total.by[x25519] > 0:
		f.Status = finding.Unprotected
		f.Evidence = strings.Join(seen, "; ")
		f.Fix = guide.Fix("make a hybrid identity with `age-keygen` from age 1.3 or later, then re-encrypt your files to its recipient", guideName)
	case total.by[hybrid] > 0 && total.by[plugin] == 0 && total.other == 0 && len(blocks) == 0:
		f.Status = finding.Protected
		f.Evidence = strings.Join(seen, "; ")
	default:
		if len(seen) > 0 {
			parts = append(parts, "read: "+strings.Join(seen, "; "))
		}
		f.Fix = guide.Fix("check where your age identities are kept", guideName)
		// Absent: no PATH entry has an age, and every location was looked
		// at and has no file (unset or does not exist).
		f.Absent = len(bins) == 0 && len(seen) == 0 && len(blocks) == 0 && empty == 0 &&
			machine.AbsentOnPath(s, "age")
	}
	f.Detail = strings.Join(parts, "; ") + ". " + limits
	return []finding.Finding{f}
}

// readSet holds the files already read, so a file two locations name is
// judged once: two spellings of one path (/ and \ on Windows, a "."
// element) or a symlink to it.
type readSet struct {
	infos []os.FileInfo
	paths map[string]bool
}

// add reports whether local is a file not read yet, and records it. A file
// that can be stat'ed (through symlinks) is compared by identity
// (os.SameFile); any other by its cleaned path.
func (r *readSet) add(local string) bool {
	key := filepath.Clean(local)
	if r.paths[key] {
		return false
	}
	if fi, err := os.Stat(local); err == nil {
		for _, o := range r.infos {
			if os.SameFile(o, fi) {
				return false
			}
		}
		r.infos = append(r.infos, fi)
	}
	r.paths[key] = true
	return true
}

// reason gives an error's cause without its text, which for an
// os.PathError names only the path pqcheck already printed.
func reason(err error) string {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	if errors.Is(err, regfile.ErrNotRegular) {
		return "not a regular file"
	}
	return "too large or unreadable"
}

func firstLine(b []byte) string {
	line, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	line = strings.TrimSpace(line)
	if len(line) > 80 {
		line = line[:80]
	}
	return line
}
