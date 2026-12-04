package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// names are the six release binaries.
var names = []string{
	"pqcheck_darwin_amd64",
	"pqcheck_darwin_arm64",
	"pqcheck_linux_amd64",
	"pqcheck_linux_arm64",
	"pqcheck_windows_amd64.exe",
	"pqcheck_windows_arm64.exe",
}

// fakeRelease is a release served from 127.0.0.1 under both
// /latest/download/ and /download/<tag>/. Four prefixes redirect:
// /hop/<rest> to the relative Location /<rest>, /abs/<rest> to the
// absolute http://<host>/<rest>, /away/<rest> to
// http://redirect.invalid/<rest>, and /loop/<rest> to itself.
//
// The handler runs on the server's goroutines and reaches the test only
// through the network, which the race detector cannot see, so mu guards
// files and sums: the handler reads them under mu and a test changes them
// through spoil.
type fakeRelease struct {
	mu    sync.Mutex
	files map[string][]byte
	sums  []byte
	hits  atomic.Int64
	url   string
}

func newFakeRelease(t *testing.T, tag string) *fakeRelease {
	t.Helper()
	r := &fakeRelease{files: map[string][]byte{}}
	var lines []string
	for _, n := range names {
		b := []byte("fake pqcheck binary " + n + "\n")
		r.files[n] = b
		sum := sha256.Sum256(b)
		lines = append(lines, hex.EncodeToString(sum[:])+"  "+n)
	}
	sort.Strings(lines)
	r.sums = []byte(strings.Join(lines, "\n") + "\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.hits.Add(1)
		p := req.URL.Path
		switch {
		case strings.HasPrefix(p, "/hop/"):
			http.Redirect(w, req, strings.TrimPrefix(p, "/hop"), http.StatusFound)
			return
		case strings.HasPrefix(p, "/abs/"):
			http.Redirect(w, req, "http://"+req.Host+strings.TrimPrefix(p, "/abs"), http.StatusFound)
			return
		case strings.HasPrefix(p, "/away/"):
			http.Redirect(w, req, "http://redirect.invalid"+strings.TrimPrefix(p, "/away"), http.StatusFound)
			return
		case strings.HasPrefix(p, "/loop/"):
			http.Redirect(w, req, p, http.StatusFound)
			return
		}
		var name string
		switch {
		case strings.HasPrefix(req.URL.Path, "/latest/download/"):
			name = strings.TrimPrefix(req.URL.Path, "/latest/download/")
		case strings.HasPrefix(req.URL.Path, "/download/"+tag+"/"):
			name = strings.TrimPrefix(req.URL.Path, "/download/"+tag+"/")
		default:
			http.NotFound(w, req)
			return
		}
		r.mu.Lock()
		b, ok := r.files[name]
		if name == "SHA256SUMS" {
			b, ok = r.sums, true
		}
		r.mu.Unlock()
		if !ok {
			http.NotFound(w, req)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(srv.Close)
	r.url = srv.URL
	return r
}

// spoil changes the served files under mu.
func (r *fakeRelease) spoil(f func(r *fakeRelease)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f(r)
}

// hostName is the release binary the scripts pick on this machine.
func hostName(t *testing.T) string {
	t.Helper()
	arch := runtime.GOARCH
	if runtime.GOOS == "darwin" {
		// install.sh picks arm64 under Rosetta; the test binary may be
		// amd64 on an arm64 Mac, so ask the machine.
		out, err := exec.Command("sysctl", "-n", "hw.optional.arm64").Output()
		if err == nil && strings.TrimSpace(string(out)) == "1" {
			arch = "arm64"
		}
	}
	n := "pqcheck_" + runtime.GOOS + "_" + arch
	if runtime.GOOS == "windows" {
		n += ".exe"
	}
	return n
}

// installer runs one install script.
type installer struct {
	script string
	target string
	run    func(t *testing.T, env []string) (string, error)
}

func repoFile(t *testing.T, name string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("..", "..", name))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// installers returns the install scripts this machine can run: install.sh
// on Linux and macOS, install.ps1 under every PowerShell found on Windows.
func installers(t *testing.T) []installer {
	t.Helper()
	var ins []installer
	if runtime.GOOS == "windows" {
		for _, ps := range []string{"powershell", "pwsh"} {
			exe, err := exec.LookPath(ps)
			if err != nil {
				continue
			}
			script := repoFile(t, "install.ps1")
			ins = append(ins, installer{script: ps, target: "pqcheck.exe", run: func(t *testing.T, env []string) (string, error) {
				// The wrapper prints a thrown message on one line;
				// PowerShell's own error view wraps it at the
				// console width.
				wrap := "try { & '" + script + "' } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }; exit 0"
				cmd := exec.Command(exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", wrap)
				return runEnv(cmd, env)
			}})
		}
		if len(ins) == 0 {
			t.Fatal("no PowerShell found on Windows")
		}
		return ins
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not found; install.sh needs it")
	}
	script := repoFile(t, "install.sh")
	for _, loc := range locales {
		ins = append(ins, installer{script: "sh-" + loc, target: "pqcheck", run: func(t *testing.T, env []string) (string, error) {
			return runEnv(exec.Command("sh", script), append(env, "LC_ALL="+loc))
		}})
	}
	return ins
}

// locales are the locales the POSIX scripts run under in the tests. Under
// en_US.UTF-8, bash 3.2 (the /bin/sh of macOS) lets [a-f] match some
// uppercase letters unless the script sets LC_ALL=C itself.
var locales = []string{"C", "en_US.UTF-8"}

func runEnv(cmd *exec.Cmd, env []string) (string, error) {
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	cmd.Env = env
	err := cmd.Run()
	return out.String(), err
}

// baseEnv is a minimal environment whose home and install directory are
// temporary. PQCHECK_* settings and, outside Windows, the locale (LANG,
// LC_*) from the caller's environment are dropped; a test that needs a
// locale sets LC_ALL.
//
// PSModulePath is kept as it is on purpose. The CI runs go test from
// pwsh, so a child powershell.exe inherits PowerShell 7's module path and
// may not load the Windows PowerShell 5.1 cmdlets (Get-FileHash among
// them). A user who starts Windows PowerShell from PowerShell 7 gets the
// same, so install.ps1 must work with it rather than the test hiding it.
func baseEnv(t *testing.T, dir string, extra ...string) []string {
	t.Helper()
	home := t.TempDir()
	var env []string
	for _, kv := range os.Environ() {
		k := strings.ToUpper(strings.SplitN(kv, "=", 2)[0])
		switch {
		case strings.HasPrefix(k, "PQCHECK_"), k == "HOME", k == "USERPROFILE", k == "LOCALAPPDATA":
			continue
		case runtime.GOOS != "windows" && (k == "LANG" || strings.HasPrefix(k, "LC_")):
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "HOME="+home, "USERPROFILE="+home, "LOCALAPPDATA="+home, "PQCHECK_INSTALL_DIR="+dir)
	return append(env, extra...)
}

// noLeftovers fails if the install directory holds anything but the target.
func noLeftovers(t *testing.T, dir, target string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Name() != target {
			t.Errorf("left behind in the install directory: %s", e.Name())
		}
	}
}

func TestInstallLatest(t *testing.T) {
	for _, in := range installers(t) {
		t.Run(in.script, func(t *testing.T) {
			r := newFakeRelease(t, "v1.2.3")
			dir := filepath.Join(t.TempDir(), "new", "bin")
			out, err := in.run(t, baseEnv(t, dir, "PQCHECK_BASE_URL="+r.url+"/"))
			if err != nil {
				t.Fatalf("install failed: %v\n%s", err, out)
			}
			name := hostName(t)
			for _, u := range []string{r.url + "/latest/download/SHA256SUMS", r.url + "/latest/download/" + name} {
				if !strings.Contains(out, "fetching "+u+"\n") && !strings.Contains(out, "fetching "+u+"\r\n") {
					t.Errorf("URL %s not printed before fetching:\n%s", u, out)
				}
			}
			got, err := os.ReadFile(filepath.Join(dir, in.target))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, r.files[name]) {
				t.Errorf("installed %q, want %q", got, r.files[name])
			}
			if runtime.GOOS != "windows" {
				fi, err := os.Stat(filepath.Join(dir, in.target))
				if err != nil {
					t.Fatal(err)
				}
				if fi.Mode().Perm() != 0o755 {
					t.Errorf("mode %v, want 0755", fi.Mode().Perm())
				}
			}
			if !strings.Contains(out, "is not on your PATH") {
				t.Errorf("no PATH hint:\n%s", out)
			}
			noLeftovers(t, dir, in.target)
		})
	}
}

func TestInstallVersion(t *testing.T) {
	for _, in := range installers(t) {
		t.Run(in.script, func(t *testing.T) {
			r := newFakeRelease(t, "v1.2.3")
			dir := t.TempDir()
			out, err := in.run(t, baseEnv(t, dir, "PQCHECK_BASE_URL="+r.url, "PQCHECK_VERSION=v1.2.3"))
			if err != nil {
				t.Fatalf("install failed: %v\n%s", err, out)
			}
			if !strings.Contains(out, "fetching "+r.url+"/download/v1.2.3/SHA256SUMS") {
				t.Errorf("versioned URL not used:\n%s", out)
			}
			if _, err := os.Stat(filepath.Join(dir, in.target)); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestInstallReplacesExisting(t *testing.T) {
	for _, in := range installers(t) {
		t.Run(in.script, func(t *testing.T) {
			r := newFakeRelease(t, "v1.2.3")
			dir := t.TempDir()
			target := filepath.Join(dir, in.target)
			if err := os.WriteFile(target, []byte("old pqcheck"), 0o755); err != nil {
				t.Fatal(err)
			}
			out, err := in.run(t, baseEnv(t, dir, "PQCHECK_BASE_URL="+r.url))
			if err != nil {
				t.Fatalf("install failed: %v\n%s", err, out)
			}
			got, err := os.ReadFile(target)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, r.files[hostName(t)]) {
				t.Errorf("target not replaced: %q", got)
			}
			noLeftovers(t, dir, in.target)
		})
	}
}

// Each case breaks the release; the script must exit non-zero, leave an
// existing target as it was and leave nothing else behind.
func TestInstallRefusesBadRelease(t *testing.T) {
	cases := []struct {
		name  string
		spoil func(r *fakeRelease, host string)
		want  string
	}{
		{"corrupted binary", func(r *fakeRelease, host string) {
			r.files[host] = append([]byte("tampered "), r.files[host]...)
		}, "SHA-256 of"},
		{"missing line", func(r *fakeRelease, host string) {
			var keep []string
			for _, l := range strings.Split(strings.TrimSuffix(string(r.sums), "\n"), "\n") {
				if !strings.HasSuffix(l, "  "+host) {
					keep = append(keep, l)
				}
			}
			r.sums = []byte(strings.Join(keep, "\n") + "\n")
		}, "no single line"},
		{"duplicate line", func(r *fakeRelease, host string) {
			sum := sha256.Sum256(r.files[host])
			r.sums = append(r.sums, []byte(hex.EncodeToString(sum[:])+"  "+host+"\n")...)
		}, "no single line"},
		{"empty SHA256SUMS", func(r *fakeRelease, host string) {
			r.sums = nil
		}, "no single line"},
		{"missing binary", func(r *fakeRelease, host string) {
			delete(r.files, host)
		}, "could not fetch"},
		// A to E sort inside a-f in en_US.UTF-8, F does not, so the
		// digest holds no F: bash 3.2 without LC_ALL=C would take it.
		{"uppercase digest", func(r *fakeRelease, host string) {
			r.sums = []byte(strings.Repeat("A0", 32) + "  " + host + "\n")
		}, "not a SHA-256"},
		// install.sh counts every two-field line naming the binary, so
		// a second, malformed line makes the first one doubtful.
		{"second line with a bad digest", func(r *fakeRelease, host string) {
			sum := sha256.Sum256(r.files[host])
			r.sums = []byte(hex.EncodeToString(sum[:]) + "  " + host + "\n" + strings.Repeat("z", 64) + "  " + host + "\n")
		}, "no single line"},
		// The release writes LF and no byte order mark; both scripts
		// refuse a file that an editor or a transfer changed. A CR stays
		// in the name, so no line names the binary.
		{"CRLF line ends", func(r *fakeRelease, host string) {
			r.sums = []byte(strings.ReplaceAll(string(r.sums), "\n", "\r\n"))
		}, "no single line"},
		// The binary's line comes first, so the mark stays in its digest.
		{"byte order mark", func(r *fakeRelease, host string) {
			sum := sha256.Sum256(r.files[host])
			r.sums = []byte("\xef\xbb\xbf" + hex.EncodeToString(sum[:]) + "  " + host + "\n")
		}, "not a SHA-256"},
	}
	for _, in := range installers(t) {
		for _, c := range cases {
			t.Run(in.script+"/"+c.name, func(t *testing.T) {
				r := newFakeRelease(t, "v1.2.3")
				host := hostName(t)
				r.spoil(func(r *fakeRelease) { c.spoil(r, host) })
				for _, fresh := range []bool{true, false} {
					dir := t.TempDir()
					target := filepath.Join(dir, in.target)
					if !fresh {
						if err := os.WriteFile(target, []byte("old pqcheck"), 0o755); err != nil {
							t.Fatal(err)
						}
					}
					out, err := in.run(t, baseEnv(t, dir, "PQCHECK_BASE_URL="+r.url))
					if err == nil {
						t.Fatalf("install succeeded:\n%s", out)
					}
					if !strings.Contains(out, c.want) || !strings.Contains(out, "nothing installed") {
						t.Errorf("output lacks %q and \"nothing installed\":\n%s", c.want, out)
					}
					got, err := os.ReadFile(target)
					switch {
					case fresh && !os.IsNotExist(err):
						t.Errorf("target exists after a failed install (%v)", err)
					case !fresh && string(got) != "old pqcheck":
						t.Errorf("existing target changed: %q, %v", got, err)
					}
					noLeftovers(t, dir, in.target)
				}
			})
		}
	}
}

// install.ps1 follows a redirect that keeps to the PQCHECK_BASE_URL rule,
// at most 10 of them; install.sh follows none for a local http base.
// Either way a refused redirect installs nothing and says so.
func TestInstallRedirects(t *testing.T) {
	for _, in := range installers(t) {
		ps := !strings.HasPrefix(in.script, "sh")
		cases := []struct {
			name, path string
			ok         bool
			want       string
		}{
			{"local to local", "/abs/hop", ps, "redirect"},
			{"local to elsewhere", "/away", false, "redirect"},
			{"loop", "/loop", false, "redirect"},
		}
		if ps {
			cases[1].want = "redirect.invalid"
			cases[2].want = "more than 10 redirects"
		}
		for _, c := range cases {
			t.Run(in.script+"/"+c.name, func(t *testing.T) {
				r := newFakeRelease(t, "v1.2.3")
				dir := t.TempDir()
				target := filepath.Join(dir, in.target)
				out, err := in.run(t, baseEnv(t, dir, "PQCHECK_BASE_URL="+r.url+c.path))
				if c.ok {
					if err != nil {
						t.Fatalf("install failed: %v\n%s", err, out)
					}
					got, err := os.ReadFile(target)
					if err != nil || !bytes.Equal(got, r.files[hostName(t)]) {
						t.Errorf("installed %q, %v", got, err)
					}
					noLeftovers(t, dir, in.target)
					return
				}
				if err == nil {
					t.Fatalf("install succeeded:\n%s", out)
				}
				if !strings.Contains(out, c.want) || !strings.Contains(out, "nothing installed") {
					t.Errorf("output lacks %q and \"nothing installed\":\n%s", c.want, out)
				}
				if _, err := os.Stat(target); !os.IsNotExist(err) {
					t.Errorf("target exists after a refused redirect (%v)", err)
				}
				noLeftovers(t, dir, in.target)
			})
		}
	}
}

// Settings the scripts must refuse before they fetch anything.
func TestInstallRefusesBadSettings(t *testing.T) {
	r := newFakeRelease(t, "v1.2.3")
	port := strings.TrimPrefix(r.url, "http://127.0.0.1:")
	cases := [][]string{
		{"PQCHECK_BASE_URL=http://example.com/releases"},
		{"PQCHECK_BASE_URL=http://127.0.0.1@evil.example:" + port},
		{"PQCHECK_BASE_URL=http://evil.example@127.0.0.1:" + port},
		{"PQCHECK_BASE_URL=http://localhost.evil.example:" + port},
		{"PQCHECK_BASE_URL=http://127.0.0.1.evil.example:" + port},
		{"PQCHECK_BASE_URL=http://127.0.0.1:" + port + "x"},
		{"PQCHECK_BASE_URL=ftp://127.0.0.1:" + port},
		{"PQCHECK_BASE_URL=127.0.0.1:" + port},
		{"PQCHECK_BASE_URL=" + r.url, "PQCHECK_VERSION=1.2.3"},
		{"PQCHECK_BASE_URL=" + r.url, "PQCHECK_VERSION=v1.2.3/../../x"},
		{"PQCHECK_BASE_URL=" + r.url, "PQCHECK_VERSION=v1.2.3;x"},
	}
	for _, in := range installers(t) {
		for _, c := range cases {
			t.Run(in.script+"/"+strings.Join(c, " "), func(t *testing.T) {
				before := r.hits.Load()
				dir := t.TempDir()
				out, err := in.run(t, baseEnv(t, dir, c...))
				if err == nil {
					t.Fatalf("install succeeded:\n%s", out)
				}
				if strings.Contains(out, "fetching") || r.hits.Load() != before {
					t.Errorf("fetched despite a bad setting:\n%s", out)
				}
				noLeftovers(t, dir, "")
			})
		}
	}
}

// install.ps1 must run on Windows PowerShell 5.1, which reads a file
// without a byte order mark in the legacy code page.
func TestInstallPS1IsASCII(t *testing.T) {
	for _, f := range []string{"install.ps1", "install.sh"} {
		b, err := os.ReadFile(repoFile(t, f))
		if err != nil {
			t.Fatal(err)
		}
		for i, c := range b {
			if c > 0x7e || (c < 0x20 && c != '\n' && c != '\r' && c != '\t') {
				t.Fatalf("%s: byte %#x at offset %d is not printable ASCII", f, c, i)
			}
		}
		if f == "install.sh" && bytes.Contains(b, []byte("\r")) {
			t.Fatalf("install.sh has a carriage return")
		}
	}
}

func TestSignDryRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the signing script runs on Linux and macOS")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not found")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(fmt.Sprintf("%064x  pqcheck_linux_amd64\n", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	script := repoFile(t, filepath.Join("scripts", "release-sign.sh"))
	env := baseEnv(t, t.TempDir(), "TMPDIR="+t.TempDir())
	out, err := runEnv(exec.Command("sh", script, "dry-run", dir), env)
	if err != nil {
		t.Fatalf("dry run failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "DRY RUN: throwaway key") {
		t.Errorf("no dry-run notice:\n%s", out)
	}
	if strings.Contains(out, "PRIVATE KEY") {
		t.Errorf("key material printed:\n%s", out)
	}
	allowed := filepath.Join(dir, "allowed_signers.dry-run")
	b, err := os.ReadFile(allowed)
	if err != nil || !strings.HasPrefix(string(b), `pqcheck-release namespaces="pqcheck-release" ssh-ed25519 `) {
		t.Fatalf("allowed signers %q, %v", b, err)
	}
	if out, err := runEnv(exec.Command("sh", script, "verify", allowed, dir), env); err != nil {
		t.Fatalf("verify failed: %v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(fmt.Sprintf("%064x  pqcheck_linux_amd64\n", 2)), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := runEnv(exec.Command("sh", script, "verify", allowed, dir), env); err == nil {
		t.Fatalf("verify accepted a changed SHA256SUMS:\n%s", out)
	}
}
