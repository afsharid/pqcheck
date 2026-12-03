package browsercheck

import (
	"bufio"
	"context"
	"errors"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/afsharid/pqcheck/internal/machine"
	"github.com/afsharid/pqcheck/internal/regfile"
)

// System is the machine the audit reads (machine.System). Tests replace
// every field.
type System machine.System

// Real returns the running system.
func Real() System { return System(machine.Real()) }

// The only programs the audit runs, by fixed absolute path. None comes
// from PATH or an environment variable. See docs/FACTS.md, "Reading
// browser versions".
const (
	plutil    = machine.Plutil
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

func (s System) path(p ...string) string { return machine.System(s).Path(p...) }

func (s System) exists(p string) bool { return machine.Exists(p) }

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

var (
	debianUpstream = machine.DebianUpstream
	snapUpstream   = machine.SnapUpstream
	snapVersion    = machine.SnapVersion
	xmlPlistString = machine.XMLPlistString
)

// plistString reads one top-level string key from an Info.plist
// (machine.System.PlistString).
func (s System) plistString(ctx context.Context, file, key string) (string, error) {
	return machine.System(s).PlistString(ctx, file, key)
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
