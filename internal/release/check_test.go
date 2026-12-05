package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// T1 of round T: before the sign job signs, it checks what it signs with
// scripts/release-check.sh: SHA256SUMS holds no CR and exactly the names
// scripts/release-files.sh prints, in that order and once each; every
// digest matches its file; install.sh and install.ps1 equal the
// checkout's; and SHA256SUMS itself has the SHA-256 the build job
// published.

// releaseFiles is what scripts/release-files.sh must print.
func releaseFiles() []string {
	return append(append([]string{}, names...), "install.ps1", "install.sh")
}

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// fakeDist writes a release directory: the six binaries as small text
// files, the checkout's install scripts and their SHA256SUMS.
func fakeDist(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	var sums bytes.Buffer
	for _, n := range releaseFiles() {
		var b []byte
		if strings.HasPrefix(n, "install.") {
			var err error
			if b, err = os.ReadFile(repoFile(t, n)); err != nil {
				t.Fatal(err)
			}
		} else {
			b = []byte("fake " + n + "\n")
		}
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o644); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&sums, "%s  %s\n", digest(b), n)
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), sums.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func editFile(t *testing.T, p string, f func(string) string) {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(f(string(b))), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseFilesList(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the release scripts run on Linux and macOS")
	}
	out, err := runEnv(exec.Command("sh", repoFile(t, filepath.Join("scripts", "release-files.sh"))), baseEnv(t, t.TempDir()))
	if err != nil {
		t.Fatalf("release-files.sh: %v\n%s", err, out)
	}
	if want := strings.Join(releaseFiles(), "\n") + "\n"; out != want {
		t.Errorf("release-files.sh prints\n%s\nwant\n%s", out, want)
	}
}

func TestReleaseCheckScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the release scripts run on Linux and macOS")
	}
	script := repoFile(t, filepath.Join("scripts", "release-check.sh"))
	root := repoFile(t, ".")
	lines := func(s string) []string { return strings.Split(strings.TrimSuffix(s, "\n"), "\n") }
	join := func(l []string) string { return strings.Join(l, "\n") + "\n" }
	cases := []struct {
		name string
		ok   bool
		want string // the third argument: "" none, "good" the right digest
		edit func(t *testing.T, dir string)
	}{
		{"good", true, "", nil},
		{"good with digest", true, "good", nil},
		{"other digest", false, strings.Repeat("0", 64), nil},
		{"digest not hex", false, strings.Repeat("g", 64), nil},
		{"duplicate name", false, "", func(t *testing.T, dir string) {
			editFile(t, filepath.Join(dir, "SHA256SUMS"), func(s string) string { return s + lines(s)[0] + "\n" })
		}},
		{"missing name", false, "", func(t *testing.T, dir string) {
			editFile(t, filepath.Join(dir, "SHA256SUMS"), func(s string) string { l := lines(s); return join(l[:len(l)-1]) })
		}},
		{"extra name", false, "", func(t *testing.T, dir string) {
			b := []byte("extra\n")
			if err := os.WriteFile(filepath.Join(dir, "extra"), b, 0o644); err != nil {
				t.Fatal(err)
			}
			editFile(t, filepath.Join(dir, "SHA256SUMS"), func(s string) string { return s + digest(b) + "  extra\n" })
		}},
		{"swapped names", false, "", func(t *testing.T, dir string) {
			editFile(t, filepath.Join(dir, "SHA256SUMS"), func(s string) string { l := lines(s); l[0], l[1] = l[1], l[0]; return join(l) })
		}},
		{"CR", false, "", func(t *testing.T, dir string) {
			editFile(t, filepath.Join(dir, "SHA256SUMS"), func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") })
		}},
		{"uppercase digest", false, "", func(t *testing.T, dir string) {
			editFile(t, filepath.Join(dir, "SHA256SUMS"), func(s string) string { l := lines(s); l[0] = strings.ToUpper(l[0][:64]) + l[0][64:]; return join(l) })
		}},
		{"changed binary", false, "", func(t *testing.T, dir string) {
			editFile(t, filepath.Join(dir, names[0]), func(s string) string { return s + "x" })
		}},
		{"changed last file, no final newline", false, "", func(t *testing.T, dir string) {
			editFile(t, filepath.Join(dir, "SHA256SUMS"), func(s string) string { return strings.TrimSuffix(s, "\n") })
			editFile(t, filepath.Join(dir, "install.sh"), func(s string) string { return s + "# x\n" })
			editFile(t, filepath.Join(dir, "install.sh"), func(s string) string { return s })
		}},
		{"other install.sh, listed", false, "", func(t *testing.T, dir string) {
			p := filepath.Join(dir, "install.sh")
			editFile(t, p, func(s string) string { return s + "# x\n" })
			b, _ := os.ReadFile(p)
			editFile(t, filepath.Join(dir, "SHA256SUMS"), func(s string) string {
				l := lines(s)
				l[len(l)-1] = digest(b) + "  install.sh"
				return join(l)
			})
		}},
		{"other install.ps1, listed", false, "", func(t *testing.T, dir string) {
			p := filepath.Join(dir, "install.ps1")
			editFile(t, p, func(s string) string { return s + "# x\n" })
			b, _ := os.ReadFile(p)
			editFile(t, filepath.Join(dir, "SHA256SUMS"), func(s string) string {
				l := lines(s)
				l[len(l)-2] = digest(b) + "  install.ps1"
				return join(l)
			})
		}},
	}
	for _, loc := range locales {
		for _, c := range cases {
			t.Run(loc+"/"+c.name, func(t *testing.T) {
				dir := fakeDist(t)
				sums, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
				if err != nil {
					t.Fatal(err)
				}
				want := c.want
				if want == "good" {
					want = digest(sums)
				}
				if c.edit != nil {
					c.edit(t, dir)
				}
				args := []string{script, dir, root}
				if want != "" {
					args = append(args, want)
				}
				cmd := exec.Command("sh", args...)
				cmd.Env = baseEnv(t, t.TempDir(), "LC_ALL="+loc)
				var stdout, stderr bytes.Buffer
				cmd.Stdout, cmd.Stderr = &stdout, &stderr
				err = cmd.Run()
				if got := err == nil; got != c.ok {
					t.Fatalf("release-check.sh: passed %v, want %v\nstdout: %s\nstderr: %s", got, c.ok, stdout.String(), stderr.String())
				}
				if c.ok && stdout.String() != "sums="+digest(sums)+"\n" {
					t.Errorf("stdout %q, want only sums=%s", stdout.String(), digest(sums))
				}
				if !c.ok && stdout.Len() > 0 {
					t.Errorf("a refusal printed on stdout: %q", stdout.String())
				}
			})
		}
	}
}

// The build job publishes the SHA-256 of SHA256SUMS; the sign job checks
// the downloaded build with release-check.sh against it before the step
// that sees the key. The names live in scripts/release-files.sh only.
func TestReleaseSignChecksWhatItSigns(t *testing.T) {
	wf := workflowFile(t, "release.yml")
	build := job(t, wf, "build")
	if !strings.Contains(build, "      sums: ${{ steps.dist.outputs.sums }}\n") {
		t.Error("the build job does not publish sums from the step dist")
	}
	dist := step(t, build, "assemble the artifact")
	for _, w := range []string{"        id: dist\n", `sh scripts/release-check.sh out/dist . >> "$GITHUB_OUTPUT"`} {
		if !strings.Contains(dist, w) {
			t.Errorf("the build's assemble step lacks %q:\n%s", w, dist)
		}
	}
	sign := job(t, wf, "sign")
	check := step(t, sign, "check the build's digests")
	if !strings.Contains(check, "        env:\n          SUMS_SHA256: ${{ needs.build.outputs.sums }}\n") {
		t.Errorf("the sign job's check does not take the build's digest:\n%s", check)
	}
	inOrder(t, "sign job", sign,
		"actions/download-artifact@",
		`sh scripts/release-check.sh out/dist . "$SUMS_SHA256"`,
		"test ! -e out/dist/SHA256SUMS.sig",
		"RELEASE_SIGNING_KEY: ${{ secrets.RELEASE_SIGNING_KEY }}",
	)
	for _, n := range releaseFiles() {
		if strings.Contains(sign, n) {
			t.Errorf("the sign job names %s itself", n)
		}
	}
	b := readText(t, repoFile(t, filepath.Join("scripts", "release-build.sh")))
	if !strings.Contains(b, `sh scripts/release-files.sh`) || strings.Contains(b, "darwin/amd64") {
		t.Error("release-build.sh does not take its names from scripts/release-files.sh")
	}
}
