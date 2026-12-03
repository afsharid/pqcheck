// Package opensslcheck reports whether each openssl executable on PATH
// lists ML-KEM among its key encapsulation algorithms.
package opensslcheck

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/guide"
	"github.com/afsharid/pqcheck/internal/machine"
)

// ID and Title of every finding this package returns.
const (
	ID    = "openssl.mlkem"
	Title = "OpenSSL ML-KEM availability"
)

// mlkemNames are the names under which OpenSSL 3.5 and later list ML-KEM
// and its hybrids in `openssl list -kem-algorithms` (docs/FACTS.md,
// "OpenSSL"). A listed entry with any of these names counts.
var mlkemNames = []string{
	"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",
	"MLKEM512", "MLKEM768", "MLKEM1024",
	"X25519MLKEM768", "X448MLKEM1024", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
}

// mldsaNames are the ML-DSA names in `openssl list -signature-algorithms`
// (docs/FACTS.md, "OpenSSL"). They are reported, never judged.
var mldsaNames = []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}

// maxClients bounds how many distinct openssl executables are reported.
const maxClients = 8

// The only argument lists pqcheck passes to openssl. Each only prints.
var allowed = [][]string{
	{"version"},
	{"list", "-kem-algorithms"},
	{"list", "-signature-algorithms"},
}

var errRefused = errors.New("opensslcheck: command not on the read-only list")

// limits is said in every finding's Detail.
const limits = "This shows what this openssl binary can do, not what any connection uses: " +
	"programs may use another TLS library (the system's or their own), and a connection " +
	"is proven with `pqcheck verify tls <host>`."

// Audit returns one finding per distinct openssl executable on PATH, or one
// unknown finding when there is none.
func Audit(ctx context.Context, s machine.System) []finding.Finding {
	bins := executables(s)
	if len(bins) == 0 {
		return []finding.Finding{{
			ID: ID, Title: Title, Status: finding.Unknown,
			Detail: "no openssl executable found on PATH. " + limits,
			Fix:    guide.Fix("nothing to do unless you use openssl", "openssl"),
		}}
	}
	var out []finding.Finding
	for _, b := range bins {
		out = append(out, check(ctx, s, b))
	}
	return out
}

// executables returns the openssl executables on PATH in PATH order, each
// file once (compared through symlinks). Relative PATH entries are skipped.
func executables(s machine.System) []string {
	sep, name := ":", "openssl"
	if s.GOOS == "windows" {
		sep, name = ";", "openssl.exe"
	}
	var out []string
	seen := map[string]bool{}
	for _, dir := range strings.Split(s.Getenv("PATH"), sep) {
		if !isAbs(s, dir) {
			continue
		}
		p := filepath.Join(dir, name)
		local := s.Path(p)
		fi, err := os.Stat(local)
		// The execute bits are checked where the file system has them.
		if err != nil || !fi.Mode().IsRegular() || (runtime.GOOS != "windows" && fi.Mode().Perm()&0o111 == 0) {
			continue
		}
		key := local
		if r, err := filepath.EvalSymlinks(local); err == nil {
			key = r
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, p)
		if len(out) == maxClients {
			break
		}
	}
	return out
}

// isAbs reports whether a PATH entry is absolute on s. On Windows that is a
// drive path (C:\ or C:/) or a UNC path; tests, which set Root, may also
// use a leading slash.
func isAbs(s machine.System, dir string) bool {
	if s.GOOS != "windows" {
		return strings.HasPrefix(dir, "/")
	}
	if len(dir) >= 3 && dir[1] == ':' && (dir[2] == '\\' || dir[2] == '/') {
		c := dir[0] | 0x20
		return c >= 'a' && c <= 'z'
	}
	if strings.HasPrefix(dir, `\\`) {
		return true
	}
	return s.Root != "" && strings.HasPrefix(dir, "/")
}

func run(ctx context.Context, s machine.System, bin string, args ...string) ([]byte, error) {
	for _, a := range allowed {
		if strings.Join(a, "\x00") == strings.Join(args, "\x00") {
			return s.Run(ctx, bin, args...)
		}
	}
	return nil, errRefused
}

func check(ctx context.Context, s machine.System, bin string) finding.Finding {
	f := finding.Finding{ID: ID, Title: Title, Status: finding.Unknown, Client: bin}
	if o, err := run(ctx, s, bin, "version"); err == nil {
		f.Version = firstLine(o)
	}
	fix := guide.Fix("install OpenSSL 3.5 or later from your system's package manager or the vendor of the program you use", "openssl")
	out, err := run(ctx, s, bin, "list", "-kem-algorithms")
	if err != nil {
		f.Detail = fmt.Sprintf("`%s list -kem-algorithms` failed: %v. %s", bin, err, limits)
		f.Fix = fix
		return f
	}
	entries, ok := parseList(out)
	if !ok {
		f.Detail = fmt.Sprintf("pqcheck could not read the output of `%s list -kem-algorithms` "+
			"(LibreSSL and OpenSSL before 3.0 have no such list). %s", bin, limits)
		f.Fix = fix
		return f
	}
	kem := matching(entries, mlkemNames)
	f.Detail = mldsaDetail(ctx, s, bin) + " " + limits
	if len(kem) > 0 {
		f.Status = finding.Protected
		f.Evidence = "openssl list -kem-algorithms: " + strings.Join(kem, "; ")
		return f
	}
	f.Status = finding.Unprotected
	f.Evidence = fmt.Sprintf("openssl list -kem-algorithms lists %d entries, none ML-KEM: %s", len(entries), strings.Join(firstN(entries, 12), "; "))
	f.Fix = fix
	return f
}

func mldsaDetail(ctx context.Context, s machine.System, bin string) string {
	out, err := run(ctx, s, bin, "list", "-signature-algorithms")
	if err != nil {
		return "ML-DSA signatures: not known (`list -signature-algorithms` failed)."
	}
	entries, ok := parseList(out)
	if !ok {
		return "ML-DSA signatures: not known (output not read)."
	}
	if m := matching(entries, mldsaNames); len(m) > 0 {
		return "ML-DSA signatures listed: " + strings.Join(m, "; ") + "."
	}
	return "ML-DSA signatures: not listed."
}

// entryRe matches one line of `openssl list -kem-algorithms` or
// `-signature-algorithms` in OpenSSL 3.x: "  { oid, name, ... } @ provider"
// or "  NAME @ provider".
var entryRe = regexp.MustCompile(`^\s+(?:\{ ([^{}]+) \}|([^\s{}@]+)) @ ([^\s{}@]+)$`)

type entry struct {
	line  string
	names []string
}

// parseList returns the entries of a list output. It is not ok when the
// output is empty or any non-empty line has another form.
func parseList(out []byte) ([]entry, bool) {
	var es []entry
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		m := entryRe.FindStringSubmatch(line)
		if m == nil {
			return nil, false
		}
		e := entry{line: strings.TrimSpace(line)}
		if m[1] != "" {
			for _, n := range strings.Split(m[1], ",") {
				e.names = append(e.names, strings.TrimSpace(n))
			}
		} else {
			e.names = []string{m[2]}
		}
		es = append(es, e)
	}
	return es, len(es) > 0
}

func matching(es []entry, names []string) []string {
	var out []string
	for _, e := range es {
	next:
		for _, n := range e.names {
			for _, want := range names {
				if strings.EqualFold(n, want) {
					out = append(out, e.line)
					break next
				}
			}
		}
	}
	return out
}

func firstN(es []entry, n int) []string {
	var out []string
	for i, e := range es {
		if i == n {
			out = append(out, fmt.Sprintf("… %d more", len(es)-n))
			break
		}
		out = append(out, e.line)
	}
	return out
}

func firstLine(b []byte) string {
	l, _, _ := strings.Cut(string(b), "\n")
	return strings.TrimSpace(l)
}
