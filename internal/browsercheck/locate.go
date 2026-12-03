package browsercheck

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"

	"github.com/afsharid/pqcheck/internal/regfile"
	"github.com/afsharid/pqcheck/internal/winreg"
)

// System is the machine the audit reads. Tests replace every field.
type System struct {
	GOOS string
	// Root is joined before every absolute path. It is empty on a real
	// system and a temporary directory in tests.
	Root   string
	Home   string
	Getenv func(string) string
	// Run executes one read-only command, named by absolute path, and
	// returns its standard output.
	Run func(ctx context.Context, name string, args ...string) ([]byte, error)
	// RegRead reads one string value from the Windows registry, such as
	// RegRead(`HKLM\SOFTWARE\Mozilla\Mozilla Firefox`, "CurrentVersion").
	RegRead func(key, value string) (string, error)
}

// Real returns the running system.
func Real() System {
	home, _ := os.UserHomeDir()
	return System{
		GOOS:   runtime.GOOS,
		Home:   home,
		Getenv: os.Getenv,
		Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if !filepath.IsAbs(name) {
				return nil, errRefused
			}
			cmd := exec.CommandContext(ctx, name, args...)
			// No PATH and no inherited variables such as LD_PRELOAD.
			cmd.Env = []string{"LC_ALL=C"}
			return cmd.Output()
		},
		RegRead: winreg.String,
	}
}

// The only programs the audit runs, by fixed absolute path. None comes
// from PATH or an environment variable. See docs/FACTS.md, "Reading
// browser versions".
const (
	plutil    = "/usr/bin/plutil"
	dpkgQuery = "/usr/bin/dpkg-query"
	rpmBin    = "/usr/bin/rpm"
)

// readOnlyCommand reports whether name and args form one of the read-only
// queries this package may run. The audit refuses everything else.
func readOnlyCommand(name string, args []string) bool {
	switch {
	case name == plutil:
		return len(args) == 6 && args[0] == "-extract" && args[2] == "raw" && args[3] == "-o" && args[4] == "-"
	case name == dpkgQuery:
		return len(args) == 3 && args[0] == "-W" && strings.HasPrefix(args[1], "-f=")
	case name == rpmBin:
		return len(args) == 4 && args[0] == "-q" && args[1] == "--qf"
	}
	return false
}

var errRefused = errors.New("browsercheck: command not on the read-only list")

func (s System) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if !readOnlyCommand(name, args) {
		return nil, errRefused
	}
	return s.Run(ctx, name, args...)
}

func (s System) path(p ...string) string {
	return filepath.Join(append([]string{s.Root}, p...)...)
}

func (s System) exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// install is one place a browser version was read from.
type install struct {
	key     string
	version string // as read, trimmed
	client  string // absolute path of the app, executable or file read; may be empty
	from    string // how the version was read
}

// versionRe matches a dotted version with an optional letter suffix
// ("131.0.6778.86", "128.5.0esr", "26.1"). It needs at least one dot, so
// Ubuntu's transitional "1snap1" does not parse. The major version starts
// with a nonzero digit, so "0.9", "007.1" and "0000.0" do not parse either.
var versionRe = regexp.MustCompile(`^([1-9]\d{0,3})(\.\d+)+([a-z]+\d*)?$`)

// major returns the major version, or -1 when v does not parse.
func major(v string) int {
	m := versionRe.FindStringSubmatch(v)
	if m == nil {
		return -1
	}
	n := 0
	for _, c := range m[1] {
		n = n*10 + int(c-'0')
	}
	return n
}

// debianUpstream reduces a dpkg version to the browser's own version.
// Debian Policy §5.6.12: the format is [epoch:]upstream_version[-debian_revision],
// the epoch is an unsigned integer, and the revision starts after the last
// hyphen. Inside upstream_version, packagers append "+…" or "~…" (for
// example Ubuntu's "161.0+build1"); pqcheck keeps the part before the first
// "+" or "~". A "+really" version (Policy §5.6.12.1, "2.3+really2.2" is
// really 2.2) is returned whole, so it does not parse and stays unknown.
// See docs/FACTS.md, "Reading browser versions".
func debianUpstream(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.Index(v, ":"); i >= 0 {
		if strings.Trim(v[:i], "0123456789") != "" || i == 0 {
			return v
		}
		v = v[i+1:]
	}
	if i := strings.LastIndex(v, "-"); i >= 0 {
		v = v[:i]
	}
	if strings.Contains(v, "really") {
		return v
	}
	if i := strings.IndexAny(v, "+~"); i >= 0 {
		v = v[:i]
	}
	return v
}

// snapUpstream drops a "-release" suffix from a snap's version: line.
func snapUpstream(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.Index(v, "-"); i >= 0 {
		v = v[:i]
	}
	return v
}

// maxVersionFile bounds the files read for a version: an Info.plist, a
// snap.yaml. Files are opened only if they are regular files, so a FIFO
// put in their place does not block the audit.
const maxVersionFile = 4 << 20

// plistString reads one top-level string key from an Info.plist. XML
// plists are parsed here; binary ones go through plutil, which only prints.
func (s System) plistString(ctx context.Context, file, key string) (string, error) {
	data, err := regfile.ReadFile(file, maxVersionFile)
	if err != nil {
		return "", err
	}
	if bytes.HasPrefix(data, []byte("bplist")) {
		out, err := s.run(ctx, plutil, "-extract", key, "raw", "-o", "-", file)
		return strings.TrimSpace(string(out)), err
	}
	return xmlPlistString(data, key)
}

func xmlPlistString(data []byte, key string) (string, error) {
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Strict = false
	depth, lastKey := 0, ""
	for {
		tok, err := d.Token()
		if err != nil {
			return "", errors.New("key " + key + " not found")
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			if depth != 3 {
				continue
			}
			var text string
			if err := d.DecodeElement(&text, &t); err != nil {
				return "", err
			}
			depth--
			if t.Name.Local == "key" {
				lastKey = text
				continue
			}
			if lastKey == key && t.Name.Local == "string" {
				return strings.TrimSpace(text), nil
			}
			lastKey = ""
		case xml.EndElement:
			depth--
		}
	}
}

// iniValue reads key from [section] of an INI file such as Firefox's
// application.ini.
func iniValue(file, section, key string) (string, error) {
	f, _, err := regfile.Open(file)
	if err != nil {
		return "", err
	}
	defer f.Close()
	in := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			in = strings.EqualFold(line[1:len(line)-1], section)
			continue
		}
		if k, v, ok := strings.Cut(line, "="); in && ok && strings.EqualFold(strings.TrimSpace(k), key) {
			return strings.TrimSpace(v), nil
		}
	}
	return "", errors.New(key + " not found in " + file)
}

// snapVersion reads the version: line of a snap's meta/snap.yaml.
func snapVersion(file string) (string, error) {
	data, err := regfile.ReadFile(file, maxVersionFile)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "version:"); ok {
			return strings.Trim(strings.TrimSpace(v), `'"`), nil
		}
	}
	return "", errors.New("no version in " + file)
}

// versionDir returns the highest version-named subdirectory of dir, as
// Chromium-based installers leave in their Application directory.
func versionDir(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	var vs []string
	for _, e := range entries {
		if e.IsDir() && major(e.Name()) >= 0 && strings.Count(e.Name(), ".") == 3 {
			vs = append(vs, e.Name())
		}
	}
	sort.Slice(vs, func(i, j int) bool { return lessVersion(vs[i], vs[j]) })
	if len(vs) == 0 {
		return ""
	}
	return vs[len(vs)-1]
}

func lessVersion(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		if len(pa[i]) != len(pb[i]) {
			return len(pa[i]) < len(pb[i])
		}
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return len(pa) < len(pb)
}
