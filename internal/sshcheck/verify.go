package sshcheck

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/regfile"
	"github.com/afsharid/pqcheck/internal/report"
)

const (
	verifyID = "ssh.verify"
	// clientVersion names pqcheck honestly in the server's log.
	clientVersion = "SSH-2.0-pqcheck"
	// hostIdentityNote marks every verify ssh finding: pqcheck measures
	// the key exchange only; it reads no known_hosts file and verifies
	// no host key.
	hostIdentityNote = "not checked; pqcheck reads no known_hosts file and verifies no host key"
)

// libsshCurve25519 is accepted by golang.org/x/crypto/ssh (kex.go line 456 in
// v0.59.0) but not exported. See docs/FACTS.md, "golang.org/x/crypto/ssh".
const libsshCurve25519 = "curve25519-sha256@libssh.org"

// Verifier performs one key exchange with one server.
type Verifier struct {
	// Log receives progress lines; each is written before the step it names.
	Log io.Writer
	// SSH is the client whose configuration is used. Empty means the first
	// ssh on PATH.
	SSH string
	// Options are passed to Resolve.
	Options Options
	// Dial opens the TCP connection. Nil means net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Timeout bounds the connection. Zero means 10 seconds.
	Timeout time.Duration

	// canRun replaces runnable in tests.
	canRun func(string) bool
}

func (v Verifier) runs(name string) bool {
	if v.canRun != nil {
		return v.canRun(name)
	}
	return runnable(name)
}

// runnable reports whether golang.org/x/crypto/ssh can run a key exchange.
func runnable(name string) bool {
	return name == libsshCurve25519 ||
		slices.Contains(ssh.SupportedAlgorithms().KeyExchanges, name) ||
		slices.Contains(ssh.InsecureAlgorithms().KeyExchanges, name)
}

// lookSSH finds the default client. Tests replace it.
var lookSSH = func() (string, error) {
	p, err := exec.LookPath("ssh")
	if err != nil {
		return "", errNoSSH
	}
	return filepath.Abs(p)
}

// errStop aborts the handshake from inside the host key callback.
var errStop = errors.New("pqcheck: key exchange observed, stopping before authentication")

func verifyTitle(host string) string { return "SSH key exchange with " + host }

// Verify reads the client's effective configuration for host with
// `ssh -G` and then runs VerifyClient. Without an ssh client the user's
// order is unknown, so it returns unknown and connects nowhere.
func (v Verifier) Verify(ctx context.Context, host string) finding.Finding {
	f := finding.Finding{ID: verifyID, Title: verifyTitle(host), Status: finding.Unknown, HostIdentity: hostIdentityNote}
	path := v.SSH
	var err error
	if path == "" {
		path, err = lookSSH()
	} else if !isExecutable(path) {
		err = fmt.Errorf("%s is not an executable file", path)
	}
	if err != nil {
		f.Detail = unknownDetail(err) + "; pqcheck needs your client's key exchange order and connected nowhere"
		return f
	}
	f.Client = path
	f.Version, _ = Version(ctx, path)
	// The host, the path and ssh -G's HostName are escaped for the terminal.
	fmt.Fprintf(v.Log, "reading the ssh configuration for %s with %s -G (no connection)\n", report.Escape(host), report.Escape(path))
	c, err := Resolve(ctx, path, host, v.Options)
	if err != nil {
		f.Detail = unknownDetail(err) + "; pqcheck connected nowhere"
		return f
	}
	r := v.VerifyClient(ctx, host, c)
	r.Client, r.Version = f.Client, f.Version
	return r
}

// khState is the result of the known_hosts check.
type khState int

const (
	khUnchecked khState = iota // no entry, no file, or no key of this type
	khMatch
	khConflict // a different key of the same type, or a revoked key
	khRefused  // OpenSSH would refuse the key under the user's config
	khLimited  // the key matches, but a hostKeyMatchLimits setting is set
)

type hostCheck struct {
	state khState
	note  string
}

// knownHosts holds the user's known_hosts files, read only.
type knownHosts struct {
	cb   ssh.HostKeyCallback
	note string // why cb is nil
	name string // the name looked up, as OpenSSH does
	// fail, when set, says why pqcheck cannot tell which known_hosts files
	// the client reads; the result is unknown and nothing is contacted.
	fail string
	seen string // with fail, what pqcheck saw in a file, for Evidence
	// files maps the name of the copy cb read to the known_hosts file.
	files map[string]string
}

// file returns the known_hosts file the copy name came from.
func (kh knownHosts) file(name string) string {
	if p, ok := kh.files[name]; ok {
		return p
	}
	return name
}

// knownHostsPath maps a known_hosts path from ssh -G to one this process
// may open, or says why it does not (a clause after the path). A leading
// "~" or "~/" is the account's home directory (lookupAccountHome), which
// ssh expands it to (tilde_expand_paths, docs/FACTS.md), never $HOME;
// "~user" and Windows' "~\" are not expanded, and on Windows "~" and "~/"
// are refused. On Windows the result takes
// the forms of scanner.localPath; a path starting with two slashes can
// name a network share and is refused. The result must be absolute; a
// relative path is never opened.
func knownHostsPath(c Client, p string) (string, string) {
	const unmapped = "is not an absolute path pqcheck can map"
	if p == "~" || strings.HasPrefix(p, "~/") {
		if scanGOOS == "windows" {
			// Win32-OpenSSH and Git for Windows' MSYS ssh each expand "~"
			// to a home directory of their own, and Git's ssh was seen
			// expanding it to another home than $HOME (docs/FACTS.md,
			// "An unexpanded ~ on Windows").
			return "", "starts with ~, which ssh on Windows expands to a home directory pqcheck does not look up"
		}
		home, err := lookupAccountHome()
		if err != nil {
			return "", fmt.Sprintf("starts with ~, which ssh expands to the account's home directory, and pqcheck cannot look that up (%v)", err)
		}
		p = filepath.Join(home, p[1:])
	}
	if scanGOOS == "windows" {
		if len(p) >= 2 && (p[0] == '/' || p[0] == '\\') && (p[1] == '/' || p[1] == '\\') {
			return "", unmapped
		}
		// Git for Windows' ssh reads a root POSIX path through its mount
		// table, which pqcheck does not read: /tmp, for one, is the user's
		// %TEMP%, not <root>\tmp (docs/FACTS.md, "POSIX known_hosts paths
		// on Windows"). Only a clean path under /etc/ssh/ is mapped
		// through the MSYS root.
		if strings.HasPrefix(p, "/") && !isMSYSDrive(p) && !msysEtcSSH(p) {
			return "", "is a POSIX path outside /etc/ssh/, which Git for Windows' ssh may read through a mount pqcheck does not read"
		}
		if isMSYSDrive(p) && !cleanMSYSDrive(p) {
			return "", "is a drive path in MSYS form with a \".\", \"..\" or empty element or a backslash, which pqcheck does not map"
		}
		var ok bool
		if p, ok = (&scanner{sshPath: c.sshPath}).localPath(p); !ok {
			return "", unmapped
		}
	}
	if !filepath.IsAbs(p) {
		return "", unmapped
	}
	return p, ""
}

// msysEtcSSH reports whether p names a file under /etc/ssh/ with no
// "." or ".." element, no empty element and no backslash.
func msysEtcSSH(p string) bool {
	const dir = "/etc/ssh/"
	return len(p) > len(dir) && strings.HasPrefix(p, dir) && !strings.Contains(p, `\`) && path.Clean(p) == p
}

// maxKnownHostsParts bounds the single-space parts of one known_hosts
// value pqcheck looks at; every join of adjacent parts is looked at.
const maxKnownHostsParts = 64

// defaultKnownHostsPair returns P when v is "P P2" and the last element of
// P is known_hosts (the user list) or ssh_known_hosts (the global list):
// the shape of OpenSSH's built-in default (docs/FACTS.md, "A home path
// with a space"). On Windows both slashes end an element.
func defaultKnownHostsPair(v string, global bool) (string, bool) {
	if len(v) < 4 || len(v)%2 != 0 {
		return "", false
	}
	p := v[:(len(v)-2)/2]
	if v != p+" "+p+"2" {
		return "", false
	}
	seps := "/"
	if scanGOOS == "windows" {
		seps = `/\`
	}
	want := "known_hosts"
	if global {
		want = "ssh_known_hosts"
	}
	return p, p[strings.LastIndexAny(p, seps)+1:] == want
}

// knownHostsSetBy says what pqcheck knows of where list i (0 user, 1
// global) comes from.
func knownHostsSetBy(c Client, i int) string {
	switch {
	case c.khSet[i] != "":
		return "the config line at " + c.khSet[i] + " sets the list"
	case c.khProven[i]:
		return "no config line pqcheck scanned sets the list and it is not OpenSSH's default pair, so an option on ssh's command line may set it"
	}
	return "pqcheck has not scanned the config files ssh reads, so it has no proof that the list is OpenSSH's default"
}

// knownHostsFiles returns the paths of known_hosts list i (0 user, 1
// global) whose value as ssh -G prints it is v, or why pqcheck cannot tell
// them. ssh -G prints the paths unquoted, joined by one space, so "A B"
// is one path with a space or two paths. pqcheck takes one reading only
// when it is proven:
//   - no line in a config file ssh reads sets the list (Resolve's scan,
//     Client.khProven), so v is OpenSSH's built-in default, and v is
//     "P P2" (defaultKnownHostsPair): the files are P and P2;
//   - otherwise every single-space part must start a path (startsPath) and
//     map to an absolute one, and no join of two or more adjacent parts
//     may be on disk: a join that exists, that Lstat fails on with another
//     error, or that pqcheck cannot map makes the result unknown.
//
// A "%" (a literal one in a path ssh reads, or a token pqcheck cannot
// expand), white space other than one space between parts, and "none"
// beside a path (OpenSSH accepts it only alone, readconf.c) are refused
// first. Nothing relative is looked at.
func knownHostsFiles(c Client, i int, v string) ([]string, string) {
	const tail = "ssh -G prints the list unquoted, the paths joined by one space, so pqcheck cannot tell a path with a single space from two paths"
	switch {
	case v == "" || strings.EqualFold(v, "none"):
		return nil, ""
	case strings.Contains(v, "%"):
		// ssh -G prints UserKnownHostsFile with its % tokens expanded and
		// "%%" as one "%", and GlobalKnownHostsFile as written
		// (docs/FACTS.md); pqcheck does not guess which a "%" is.
		return nil, fmt.Sprintf("the known_hosts value %q holds a %%, which is a literal %% in a path ssh reads or a %%-token pqcheck cannot expand; pqcheck does not guess which", v)
	case strings.Join(strings.Fields(v), " ") != v:
		return nil, fmt.Sprintf("the known_hosts value %q has white space other than one space between its parts; %s", v, tail)
	}
	parts := strings.Split(v, " ")
	if slices.ContainsFunc(parts, func(p string) bool { return strings.EqualFold(p, "none") }) {
		return nil, fmt.Sprintf("the known_hosts value %q has \"none\" beside a path, which OpenSSH accepts only alone, so it is a path with a space pqcheck cannot place", v)
	}
	if c.khProven[i] {
		if p, ok := defaultKnownHostsPair(v, i == 1); ok {
			return []string{p, p + "2"}, ""
		}
	}
	if len(parts) > maxKnownHostsParts {
		return nil, fmt.Sprintf("the known_hosts value %q has more than %d parts; %s, and %s", v, maxKnownHostsParts, knownHostsSetBy(c, i), tail)
	}
	for _, p := range parts {
		if !startsPath(p) {
			return nil, fmt.Sprintf("the known_hosts value %q has the part %q, which does not start an absolute path; %s, and %s", v, p, knownHostsSetBy(c, i), tail)
		}
		if _, why := knownHostsPath(c, p); why != "" {
			return nil, fmt.Sprintf("the known_hosts path %q %s, so pqcheck does not open it", p, why)
		}
	}
	for a := range parts {
		for b := a + 2; b <= len(parts); b++ {
			q := strings.Join(parts[a:b], " ")
			local, why := knownHostsPath(c, q)
			if why != "" {
				return nil, fmt.Sprintf("the known_hosts value %q may hold the path %q, which pqcheck cannot use: it %s; %s, and %s", v, q, why, knownHostsSetBy(c, i), tail)
			}
			if _, err := os.Lstat(local); err == nil {
				return nil, fmt.Sprintf("the known_hosts value %q may hold the path %q, which exists; %s, and %s", v, q, knownHostsSetBy(c, i), tail)
			} else if !errors.Is(err, fs.ErrNotExist) {
				return nil, fmt.Sprintf("the known_hosts value %q may hold the path %q, which pqcheck cannot look at (%v); %s, and %s", v, q, err, knownHostsSetBy(c, i), tail)
			}
		}
	}
	return parts, ""
}

// khMaxName is the longest name known_hosts is searched for, in bytes:
// a DNS name's bound (RFC 1035). Above it the wildcard match cost is not
// bounded.
const khMaxName = 253

// khNameFail is the known_hosts verdict for a looked-up name outside
// the accepted form: unknown before connecting.
func khNameFail(host, why string) knownHosts {
	why = fmt.Sprintf("the name known_hosts is searched for, %q, %s", host, why)
	return knownHosts{
		seen: why + ", so the host key was not checked",
		fail: why + "; OpenSSH and the library pqcheck uses could read it differently, so the file is not used",
	}
}

func loadKnownHosts(c Client, hostname, port string) knownHosts {
	// The host name was already checked against the form pqcheck dials
	// (badHostName); it is looked up lowercased, as OpenSSH lowercases it
	// (sshconnect.c ssh_login). HostKeyAlias, also lowercased before its
	// lookup (ssh.c), still must be in the one form the two readers
	// accept, so a file that matches for OpenSSH matches for the library
	// too (docs/FACTS.md "the name known_hosts is searched for").
	host := asciiLower(hostname)
	wantPort := port
	if c.HostKeyAlias != "" {
		host = asciiLower(c.HostKeyAlias)
		if why := khLookupName(host); why != "" {
			return khNameFail(host, why)
		}
		// OpenSSH looks the alias up without the port.
		wantPort = "22"
	}
	kh := knownHosts{name: net.JoinHostPort(host, wantPort)}
	// The matcher reads the name back from this host:port form with
	// net.SplitHostPort, which strips one bracket pair: "[myalias]"
	// comes back "myalias" (x/crypto knownhosts.go check L365,
	// IsHostAuthority L156). The accepted form admits no brackets; the
	// check stays as defence in depth against a name that still does not
	// come back unchanged.
	if h, p, err := net.SplitHostPort(kh.name); err != nil || h != host || p != wantPort {
		why := fmt.Sprintf("the name known_hosts is searched for, %q, does not come back from the host:port form the matcher parses unchanged", host)
		kh.seen = why + ", so the host key was not checked"
		kh.fail = why + "; OpenSSH looks the name up literally, so the two would search for different names"
		return kh
	}
	var files []string
	var data [][]byte
	total := 0
	for i, l := range [][]string{c.UserKnownHosts, c.GlobalKnownHosts} {
		list, fail := knownHostsFiles(c, i, strings.Join(l, " "))
		if fail != "" {
			kh.seen, kh.fail = fail, fail
			return kh
		}
		for _, p := range list {
			local, b, read, fail := knownHostsEntry(c, p)
			if fail != "" {
				kh.seen, kh.fail = fail, fail
				return kh
			}
			if read {
				// The bound holds for the files together, not each:
				// two full lists would otherwise hold it 128 times
				// over, and the match cost would not be bounded.
				total += len(b)
				if total > khMaxFile {
					why := fmt.Sprintf("with %q the known_hosts files total %d bytes; pqcheck reads at most %d across them all", p, total, khMaxFile)
					kh.seen = why + ", so the host key was not checked"
					kh.fail = why + "; the wildcard match cost is not bounded above that bound"
					return kh
				}
				files = append(files, local)
				data = append(data, b)
			}
		}
	}
	if len(files) == 0 {
		kh.note = "no known_hosts file found"
		return kh
	}
	for i, p := range files {
		if n, why := khBadLine(data[i]); n > 0 {
			at := fmt.Sprintf("the known_hosts file %q line %d %s", p, n, why)
			kh.seen = at + "; ssh and pqcheck may read this file differently, so the host key was not checked"
			kh.fail = at + "; pqcheck uses a known_hosts file only when every line has a form OpenSSH and the library pqcheck uses read the same way (docs/FACTS.md \"known_hosts line format\")"
			return kh
		}
	}
	cb, names, err := knownHostsCopy(files, data)
	if errors.Is(err, errInterrupt) {
		kh.fail = err.Error() + " while pqcheck was reading known_hosts"
		return kh
	}
	if err != nil {
		kh.note = "known_hosts could not be read: " + err.Error()
		return kh
	}
	kh.cb, kh.files = cb, names
	return kh
}

// errInterrupt says a caught interrupt stopped the known_hosts copies.
var errInterrupt = errors.New("interrupted")

// khCopyWriteFile writes one private copy; tests replace it.
var khCopyWriteFile = os.WriteFile

// knownHostsCopy hands x/crypto's knownhosts private copies of the bytes
// pqcheck checked, so a file that changes after the check is not read
// again: knownhosts.New reads only named files. The copies go in a new
// directory only this process can read, and are removed once parsed. The
// returned map turns a copy's name back into the file it came from.
// Copy names are one width ("kh-0001.tmp"): a shorter one could prefix a
// longer one and the name replacement below would corrupt it. An
// interrupt caught while the copies exist aborts the read with
// errInterrupt, so the copies are removed and nothing is contacted.
func knownHostsCopy(files []string, data [][]byte) (ssh.HostKeyCallback, map[string]string, error) {
	sig := make(chan os.Signal, 1)
	defer notifyInterrupt(sig)()
	dir, err := os.MkdirTemp("", "pqcheck-known_hosts-")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(dir)
	names := map[string]string{}
	copies := make([]string, len(files))
	for i, p := range files {
		if s := pending(sig); s != nil {
			return nil, nil, fmt.Errorf("%w (%v)", errInterrupt, s)
		}
		copies[i] = filepath.Join(dir, fmt.Sprintf("kh-%04d.tmp", i))
		names[copies[i]] = p
		if err := khCopyWriteFile(copies[i], data[i], 0o600); err != nil {
			var pe *os.PathError
			if errors.As(err, &pe) {
				// A PathError names the copy, not the file it is a copy of.
				return nil, nil, fmt.Errorf("%s: %s: %w", p, pe.Op, pe.Err)
			}
			return nil, nil, fmt.Errorf("%s: %w", p, err)
		}
	}
	cb, err := knownhosts.New(copies...)
	if s := pending(sig); s != nil {
		return nil, nil, fmt.Errorf("%w (%v)", errInterrupt, s)
	}
	if err != nil {
		msg := err.Error()
		for c, p := range names {
			msg = strings.ReplaceAll(msg, c, p)
		}
		return nil, nil, errors.New(msg)
	}
	return cb, names, nil
}

// asciiLower lowercases A to Z only, as OpenSSH's lowercase() does in the
// C locale.
func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

// knownHostsEntry looks at one known_hosts path p of a list
// knownHostsFiles returned. It returns the local path, the file's bytes
// and true when pqcheck reads p, or the reason the result must be unknown.
// Only a file that is not there is skipped, as ssh skips it. One that is
// there but unreadable (a permission, a dangling directory part, a read
// error) fails the check before connecting: skipping it could pass a key
// it revokes or replaces through the next file of the list. So a file
// that is there must be a regular file of at most khMaxFile bytes pqcheck
// can read (regfile opens without blocking, so a FIFO swapped in after
// its stat is refused, not waited on). This is the only read of the file.
// A relative path is never opened, read or looked at (knownHostsPath).
func knownHostsEntry(c Client, p string) (string, []byte, bool, string) {
	local, why := knownHostsPath(c, p)
	if why != "" {
		return "", nil, false, fmt.Sprintf("the known_hosts path %q %s, so pqcheck does not open it", p, why)
	}
	data, err := regfile.ReadFile(local, khMaxFile)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil, false, ""
	}
	if err != nil {
		return "", nil, false, fmt.Sprintf("the known_hosts path %q cannot be read (%v)", p, err)
	}
	return local, data, true, ""
}

// khCall runs the knownhosts callback so the caller's deadline cuts a
// slow wildcard match: the callback does not take a context. A cut call
// keeps matching on its own goroutine until it finishes; the file, name
// and pattern bounds keep that short (docs/FACTS.md "known_hosts line
// format").
func khCall(ctx context.Context, cb func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cb() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// knownTypes returns the key types known_hosts holds for the host. It asks
// with a throwaway key, which matches nothing. slow is true when the
// match did not finish within ctx.
func (kh knownHosts) knownTypes(ctx context.Context) (types []string, slow bool) {
	if kh.cb == nil {
		return nil, false
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, false
	}
	probe, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, false
	}
	err = khCall(ctx, func() error { return kh.cb(kh.name, &net.TCPAddr{IP: net.IPv4zero}, probe) })
	if errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
		return nil, true
	}
	var ke *knownhosts.KeyError
	if errors.As(err, &ke) {
		var out []string
		for _, k := range ke.Want {
			if !slices.Contains(out, k.Key.Type()) {
				out = append(out, k.Key.Type())
			}
		}
		return out, false
	}
	return nil, false
}

func (kh knownHosts) check(ctx context.Context, remote net.Addr, key ssh.PublicKey) hostCheck {
	if kh.cb == nil {
		return hostCheck{khUnchecked, "host key not checked: " + kh.note}
	}
	err := khCall(ctx, func() error { return kh.cb(kh.name, remote, key) })
	if errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
		return hostCheck{khUnchecked, "the known_hosts match did not finish within the verifier's time limit"}
	}
	var ke *knownhosts.KeyError
	var re *knownhosts.RevokedError
	switch {
	case err == nil:
		return hostCheck{khMatch, "host key matches known_hosts"}
	case errors.As(err, &re):
		return hostCheck{khConflict, "WARNING: this host key is marked @revoked in known_hosts"}
	case errors.As(err, &ke) && len(ke.Want) == 0:
		return hostCheck{khUnchecked, "host key not checked: " + knownhosts.Normalize(kh.name) + " is not in known_hosts"}
	case errors.As(err, &ke):
		var types []string
		for _, w := range ke.Want {
			if w.Key.Type() == key.Type() {
				return hostCheck{khConflict, "WARNING: known_hosts holds a different " + key.Type() +
					" key for this host (" + kh.file(w.Filename) + fmt.Sprintf(" line %d", w.Line) + "); the server may not be the one you know"}
			}
			types = append(types, w.Key.Type())
		}
		return hostCheck{khUnchecked, "host key not checked: no " + key.Type() + " key in known_hosts (it has " + strings.Join(types, ", ") + ")"}
	default:
		return hostCheck{khUnchecked, "host key not checked: " + err.Error()}
	}
}

// applyHostKeyRules applies the host key settings from `ssh -G` that would
// make OpenSSH refuse a key pqcheck accepted, or that pqcheck cannot check.
func applyHostKeyRules(c Client, key ssh.PublicKey, hc hostCheck) hostCheck {
	keys := []ssh.PublicKey{key}
	if cert, ok := key.(*ssh.Certificate); ok {
		keys = []ssh.PublicKey{cert.Key, cert.SignatureKey}
		if c.CASignatureAlgorithms != nil && cert.Signature != nil &&
			!slices.Contains(c.CASignatureAlgorithms, cert.Signature.Format) {
			return hostCheck{khRefused, hc.note + fmt.Sprintf("; host certificate signed with %s, which CASignatureAlgorithms does not list", cert.Signature.Format)}
		}
	}
	if c.RequiredRSASize > 0 {
		for _, k := range keys {
			cp, ok := k.(ssh.CryptoPublicKey)
			if !ok {
				continue
			}
			if rk, ok := cp.CryptoPublicKey().(*rsa.PublicKey); ok && rk.N.BitLen() < c.RequiredRSASize {
				return hostCheck{khRefused, hc.note + fmt.Sprintf("; RSA key of %d bits is below RequiredRSASize %d", rk.N.BitLen(), c.RequiredRSASize)}
			}
		}
	}
	if hc.state == khMatch {
		for _, l := range hostKeyMatchLimits {
			if l.set(l.value(c)) {
				return hostCheck{khLimited, hc.note + "; " + l.note}
			}
		}
	}
	return hc
}

// hostKeyMatchLimits are the ssh -G settings that keep a key known_hosts
// matches from being enough for protected: with one set, ssh may revoke
// the key or record another from a source pqcheck does not read, check
// more than the host name entry, or connect from another address than
// pqcheck does (docs/FACTS.md, "Host key sources pqcheck does not read").
// Each row is the ssh -G key, how pqcheck reads its value, when it counts
// as set, and the note. pqcheck never runs KnownHostsCommand and prints no
// value.
var hostKeyMatchLimits = []struct {
	key   string
	value func(Client) string
	set   func(string) bool
	note  string
}{
	{"revokedhostkeys", func(c Client) string { return c.RevokedHostKeys }, notNone,
		"RevokedHostKeys is set; pqcheck does not read it"},
	{"knownhostscommand", func(c Client) string { return c.KnownHostsCommand }, notNone,
		"KnownHostsCommand is set; pqcheck does not run it"},
	{"gssapikeyexchange", func(c Client) string { return c.GSSAPIKeyExchange }, isYes,
		"GSSAPIKeyExchange is yes; ssh may then run a GSSAPI key exchange, which pqcheck does not"},
	{"checkhostip", func(c Client) string { return c.CheckHostIP }, isYes,
		"CheckHostIP is yes; ssh then also checks the server's address in known_hosts, and pqcheck does not"},
	{"bindaddress", func(c Client) string { return c.BindAddress }, notNone,
		"BindAddress is set; ssh connects from that address and pqcheck does not"},
	{"bindinterface", func(c Client) string { return c.BindInterface }, notNone,
		"BindInterface is set; ssh connects from that interface and pqcheck does not"},
}

// notNone reports a value that is not empty and not "none".
func notNone(v string) bool { return v != "" && !strings.EqualFold(v, "none") }

// isYes reports the value "yes".
func isYes(v string) bool { return strings.EqualFold(v, "yes") }

// keyTypeOf maps a host key algorithm to the key type known_hosts stores.
func keyTypeOf(algo string) string {
	switch algo {
	case ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512:
		return ssh.KeyAlgoRSA
	}
	return algo
}

// plainKeyType maps a host key algorithm to the plain key type known_hosts
// stores: a certificate algorithm to its key's type (sshkey_type_plain),
// an RSA signature algorithm to ssh-rsa.
func plainKeyType(algo string) string {
	if base, ok := strings.CutSuffix(algo, "-cert-v01@openssh.com"); ok {
		algo = base
		if strings.HasPrefix(base, "sk-") {
			algo += "@openssh.com"
		}
	}
	return keyTypeOf(algo)
}

// sshHostKeyOrder returns the host key algorithms OpenSSH offers, from
// names, the HostKeyAlgorithms ssh -G printed, and known, the key types
// known_hosts holds for the host (sshconnect2.c ssh_kex2 and
// order_hostkeyalgs; docs/FACTS.md "Host key order"). OpenSSH reorders
// only when HostKeyAlgorithms is unset or starts with "+" or "-"; reorder
// is true only when pqcheck has evidence of that (Client.hkaProven).
// Then, when the plain type of the first name is known, the list is used
// as it is; otherwise the names of known types go first, each group in
// its order. pqcheck does not mirror the "@cert-authority" rule, which
// also puts every certificate algorithm first.
func sshHostKeyOrder(names, known []string, reorder bool) []string {
	if !reorder || len(names) == 0 || slices.Contains(known, plainKeyType(names[0])) {
		return names
	}
	var first, rest []string
	for _, n := range names {
		if slices.Contains(known, plainKeyType(n)) {
			first = append(first, n)
		} else {
			rest = append(rest, n)
		}
	}
	return append(first, rest...)
}

// offerable reports whether x/crypto implements the host key algorithm.
func offerable(n string) bool {
	return slices.Contains(ssh.SupportedAlgorithms().HostKeys, n) || slices.Contains(ssh.InsecureAlgorithms().HostKeys, n)
}

// hostKeyOrder returns OpenSSH's order (sshHostKeyOrder) minus names
// x/crypto does not implement. An empty result for an empty list means
// the x/crypto default; VerifyClient connects nowhere when a list it was
// given empties.
func hostKeyOrder(names, known []string, reorder bool) []string {
	var out []string
	for _, n := range sshHostKeyOrder(names, known, reorder) {
		if offerable(n) {
			out = append(out, n)
		}
	}
	return out
}

// unofferedHostKeys returns the host key algorithms in order, ssh's order,
// that pqcheck left out because x/crypto does not implement them, that
// the server lists, and that ssh may negotiate instead of neg, the one
// negotiated: those before neg in order, and those of a key type known
// lists. When neg is not in order, every such name counts.
func unofferedHostKeys(order, server, known []string, neg string) []string {
	at := slices.Index(order, neg)
	var out []string
	for i, n := range order {
		if offerable(n) || !slices.Contains(server, n) {
			continue
		}
		if at < 0 || i < at || slices.Contains(known, plainKeyType(n)) {
			out = append(out, n)
		}
	}
	return out
}

// badHostName says why a host name `ssh -G` printed is not one pqcheck
// connects to: empty, over the 253-byte DNS limit (RFC 1035), holding
// white space, a control, invisible or bidirectional character or a
// non-ASCII byte (anything outside 0x21–0x7e), or a bracket —
// net.JoinHostPort adds the brackets of an IPv6 address itself, so a name
// that already holds one is not a host name. Else "".
func badHostName(h string) string {
	switch {
	case h == "":
		return "is empty"
	case len(h) > 253:
		return fmt.Sprintf("is %d bytes; a DNS name is at most 253 (RFC 1035)", len(h))
	}
	for _, r := range h {
		if r <= 0x20 || r >= 0x7f {
			return "holds white space, a control, invisible or bidirectional character, or a non-ASCII byte"
		}
	}
	if strings.ContainsAny(h, "[]") {
		return "holds a bracket"
	}
	return ""
}

// VerifyClient makes one connection to the server named by c. It offers
// the client's key exchange order minus what x/crypto cannot run, stops
// after the host key signature verified and before authentication, and
// judges the negotiated algorithm X against the skipped names P that come
// before it in the client's order.
func (v Verifier) VerifyClient(ctx context.Context, host string, c Client) finding.Finding {
	f := finding.Finding{ID: verifyID, Title: verifyTitle(host), Status: finding.Unknown, HostIdentity: hostIdentityNote}
	if why := badHostName(c.Hostname); why != "" {
		f.Evidence = fmt.Sprintf("the host name %q %s", c.Hostname, why)
		f.Detail = f.Evidence + "; pqcheck dials only a name it would write itself, so it connected nowhere"
		return f
	}
	if c.Port == "" {
		f.Evidence = "the `ssh -G` output had no port value"
		f.Detail = f.Evidence + "; it connected nowhere"
		return f
	}
	port := c.Port
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		why := fmt.Sprintf("the port %q is not a number from 1 to 65535 without a leading zero", port)
		f.Evidence = why + ", so the host key was not checked"
		f.Detail = why + "; it connected nowhere"
		return f
	}
	if c.Proxy != "" {
		f.Evidence = fmt.Sprintf("your config sets %q for this host", c.Proxy)
		f.Detail = f.Evidence + "; it routes the connection through a command or host pqcheck cannot run, so pqcheck connected nowhere"
		return f
	}
	hostname := c.Hostname
	addr := net.JoinHostPort(hostname, port)
	note := "one connection, no authentication was attempted"

	var offer []string
	for _, k := range c.Kex {
		if v.runs(k) {
			offer = append(offer, k)
		}
	}
	if len(offer) == 0 {
		f.Detail = "pqcheck cannot run any key exchange your client offers (" + strings.Join(c.Kex, ", ") + "); it connected nowhere"
		return f
	}

	network, ok := dialNetwork(c.AddressFamily)
	if !ok {
		f.Detail = fmt.Sprintf("AddressFamily is %q, which pqcheck does not know; it connected nowhere", c.AddressFamily)
		return f
	}

	timeout := v.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	kh := loadKnownHosts(c, hostname, port)
	if kh.fail != "" {
		f.Evidence = kh.seen
		f.Detail = kh.fail + "; it connected nowhere"
		return f
	}
	known, slow := kh.knownTypes(ctx)
	if slow {
		f.Evidence = fmt.Sprintf("the known_hosts search for the host did not finish within %s", timeout)
		f.Detail = "the known_hosts match cost is bounded (docs/FACTS.md \"known_hosts line format\") but the match ran out of time; it connected nowhere"
		return f
	}
	sshOrder := sshHostKeyOrder(c.HostKeys, known, c.hkaProven)
	hostKeys := hostKeyOrder(c.HostKeys, known, c.hkaProven)
	if len(c.HostKeys) > 0 && len(hostKeys) == 0 {
		// An empty list would mean the x/crypto default, which this
		// client never offers.
		f.Detail = "pqcheck cannot run any host key algorithm your client offers (HostKeyAlgorithms " + strings.Join(c.HostKeys, ",") + "); it connected nowhere"
		return f
	}

	dial := v.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}

	fmt.Fprintf(v.Log, "connecting to %s\n", report.Escape(addr))
	raw, err := dial(ctx, network, addr)
	if err != nil {
		f.Detail = fmt.Sprintf("could not connect to %s: %v", addr, err)
		return f
	}
	defer raw.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	conn := &sniffConn{Conn: raw}

	var seen ssh.PublicKey
	var hc hostCheck
	cfg := &ssh.ClientConfig{
		User:              "pqcheck",
		ClientVersion:     clientVersion,
		Config:            ssh.Config{KeyExchanges: offer},
		HostKeyAlgorithms: hostKeys,
		HostKeyCallback: func(_ string, remote net.Addr, key ssh.PublicKey) error {
			seen = key
			hc = kh.check(ctx, remote, key)
			hc = applyHostKeyRules(c, key, hc)
			return errStop
		},
	}
	if sc, _, _, err := ssh.NewClientConn(conn, addr, cfg); err == nil {
		sc.Close() // unreachable: the callback always fails the handshake
	} else if seen == nil {
		var neg *ssh.AlgorithmNegotiationError
		if errors.As(err, &neg) && neg.What == "key exchange" {
			f.Detail = fmt.Sprintf("the server lists none of the key exchanges pqcheck offered (%s); it lists %s",
				strings.Join(offer, ", "), strings.Join(neg.RequestedAlgorithms, ", "))
			return f
		}
		f.Detail = fmt.Sprintf("handshake with %s failed: %v", addr, err)
		return f
	}

	x := negotiated(conn.sent.list(), conn.received.list())
	idx := slices.Index(c.Kex, x)
	if x == "" || idx < 0 {
		f.Detail = "the exchange completed but pqcheck could not tell which algorithm was negotiated, or it is not in your client's order; " + note
		return f
	}
	var skipped []string
	for _, k := range c.Kex[:idx] {
		if !v.runs(k) {
			skipped = append(skipped, k)
		}
	}

	f.Evidence = fmt.Sprintf("negotiated %s; host key %s %s; %s", x, seen.Type(), ssh.FingerprintSHA256(seen), hc.note)
	if len(skipped) > 0 {
		f.Evidence += "; your client prefers " + strings.Join(skipped, ", ") + " before it, which pqcheck cannot offer"
	}
	f.Status, f.Detail = judge(x, skipped, hc)
	if other := unofferedHostKeys(sshOrder, conn.received.hostKeyList(), known, negotiated(conn.sent.hostKeyList(), conn.received.hostKeyList())); len(other) > 0 {
		f.Evidence += "; the server lists the host key algorithm " + strings.Join(other, ", ") + ", which your ssh may use and pqcheck cannot offer"
		if f.Status == finding.Protected {
			f.Status = finding.Unknown
			f.Detail = "your ssh may check the host key with " + strings.Join(other, " or ") + ", which pqcheck cannot offer, so pqcheck did not see the host key ssh would check"
		}
	}
	f.Detail = strings.ReplaceAll(f.Detail, "<host>", host) + "; " + note
	return f
}

// dialNetwork maps AddressFamily as ssh -G prints it to the network ssh
// connects over: any address family when it is absent or "any", IPv4 only
// for "inet", IPv6 only for "inet6" (ssh_config(5)). ok is false for any
// other value.
func dialNetwork(family string) (network string, ok bool) {
	switch strings.ToLower(family) {
	case "", "any":
		return "tcp", true
	case "inet":
		return "tcp4", true
	case "inet6":
		return "tcp6", true
	}
	return "", false
}

// judge applies the evidence rule to the negotiated algorithm x, the
// skipped names before it and the known_hosts result.
func judge(x string, skipped []string, hc hostCheck) (finding.Status, string) {
	if hc.state == khRefused {
		return finding.Unknown, "OpenSSH would refuse this host key under your config: " + hc.note
	}
	if hc.state == khConflict {
		return finding.Unknown, "the server's host key does not match what known_hosts records, so pqcheck cannot say whose exchange this was"
	}
	if len(skipped) > 0 {
		if KindOf(x) == Classical && !slices.ContainsFunc(skipped, func(s string) bool { return KindOf(s) != Classical }) {
			return finding.Unprotected, "every algorithm your client might negotiate first here is classical"
		}
		return finding.Unknown, "your ssh may negotiate " + strings.Join(skipped, " or ") +
			" instead, which pqcheck cannot run; check with: ssh -v <host> 2>&1 | grep 'kex: algorithm'"
	}
	switch KindOf(x) {
	case Hybrid:
		if hc.state == khLimited {
			return finding.Unknown, "the hybrid exchange completed and the host key matches known_hosts, but with this setting known_hosts alone does not show what ssh accepts (see the evidence)"
		}
		if hc.state != khMatch {
			return finding.Unknown, "the hybrid exchange completed, but the peer identity was not checked against known_hosts"
		}
		return finding.Protected, "the hybrid exchange completed with the server known_hosts records"
	case Classical:
		return finding.Unprotected, "your client's order negotiates a classical exchange with this server"
	}
	return finding.Unknown, x + " is not in pqcheck's key exchange table"
}
