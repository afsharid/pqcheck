package release

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// wingetManifestVersion is the winget manifest schema the templates use:
// the version winget-pkgs accepts that is nearest to what the CI runner's
// winget knows (docs/FACTS.md, "Packaging").
const wingetManifestVersion = "1.12.0"

// wingetTypes maps each template to its manifest type.
var wingetTypes = map[string]string{
	"winget/afsharid.pqcheck.yaml":              "version",
	"winget/afsharid.pqcheck.installer.yaml":    "installer",
	"winget/afsharid.pqcheck.locale.en-US.yaml": "defaultLocale",
}

func packagingArgs(t *testing.T) (sums string, args []string) {
	t.Helper()
	dir := t.TempDir()
	sums = filepath.Join(dir, "SHA256SUMS")
	var b strings.Builder
	for i, n := range names {
		fmt.Fprintf(&b, "%064x  %s\n", 0xa0+i, n)
	}
	if err := os.WriteFile(sums, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	return sums, []string{
		"v1.2.3", sums,
		"https://github.com/afsharid/pqcheck/releases/download/v1.2.3/",
		"https://github.com/afsharid/pqcheck/archive/refs/tags/v1.2.3.tar.gz",
		strings.Repeat("5", 64),
		filepath.Join(dir, "out"),
	}
}

func runPackaging(t *testing.T, loc string, args []string) (string, error) {
	t.Helper()
	script := repoFile(t, filepath.Join("scripts", "release-packaging.sh"))
	return runEnv(exec.Command("sh", append([]string{script}, args...)...), baseEnv(t, t.TempDir(), "LC_ALL="+loc))
}

func TestPackaging(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the packaging script runs on Linux and macOS")
	}
	_, args := packagingArgs(t)
	out, err := runPackaging(t, "en_US.UTF-8", args)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	read := func(rel string) string {
		b, err := os.ReadFile(filepath.Join(args[5], rel))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "@") && !strings.HasSuffix(rel, ".rb") {
			t.Errorf("%s: template field left:\n%s", rel, b)
		}
		return string(b)
	}

	rb := read("homebrew/pqcheck.rb")
	for _, want := range []string{
		`url "https://github.com/afsharid/pqcheck/archive/refs/tags/v1.2.3.tar.gz"`,
		`sha256 "` + strings.Repeat("5", 64) + `"`,
		`license "Apache-2.0"`,
		`depends_on "go" => :build`,
		`std_go_args(ldflags: "-s -w -X main.version=v#{version}")`,
		"test do",
	} {
		if !strings.Contains(rb, want) {
			t.Errorf("formula lacks %q:\n%s", want, rb)
		}
	}
	if strings.Contains(rb, "@SOURCE") {
		t.Errorf("formula keeps a template field:\n%s", rb)
	}

	// Required fields from the winget schemas (see docs/FACTS.md).
	required := map[string][]string{
		"winget/afsharid.pqcheck.yaml": {
			"PackageIdentifier: afsharid.pqcheck", "PackageVersion: 1.2.3",
			"DefaultLocale: en-US", "ManifestType: version", "ManifestVersion: " + wingetManifestVersion + "\n",
		},
		"winget/afsharid.pqcheck.installer.yaml": {
			"PackageIdentifier: afsharid.pqcheck", "PackageVersion: 1.2.3",
			"InstallerType: portable", "ManifestType: installer", "ManifestVersion: " + wingetManifestVersion + "\n",
			"- Architecture: x64\n  InstallerUrl: https://github.com/afsharid/pqcheck/releases/download/v1.2.3/pqcheck_windows_amd64.exe\n  InstallerSha256: " + strings.ToUpper(fmt.Sprintf("%064x", 0xa4)) + "\n",
			"- Architecture: arm64\n  InstallerUrl: https://github.com/afsharid/pqcheck/releases/download/v1.2.3/pqcheck_windows_arm64.exe\n  InstallerSha256: " + strings.ToUpper(fmt.Sprintf("%064x", 0xa5)) + "\n",
		},
		"winget/afsharid.pqcheck.locale.en-US.yaml": {
			"PackageIdentifier: afsharid.pqcheck", "PackageVersion: 1.2.3",
			"PackageLocale: en-US", "Publisher: afsharid\n", "PackageName: pqcheck",
			"License: Apache-2.0", "ShortDescription: ", "ManifestType: defaultLocale",
			"ManifestVersion: " + wingetManifestVersion + "\n",
		},
	}
	for rel, wants := range required {
		s := read(rel)
		schema := "# yaml-language-server: $schema=https://aka.ms/winget-manifest." + wingetTypes[rel] + "." + wingetManifestVersion + ".schema.json\n"
		if !strings.HasPrefix(s, schema) {
			t.Errorf("%s: first line is not %q", rel, schema)
		}
		if n := strings.Count(s, "ManifestVersion: "); n != 1 {
			t.Errorf("%s: %d ManifestVersion lines, want 1", rel, n)
		}
		for _, w := range wants {
			if !strings.Contains(s, w) {
				t.Errorf("%s lacks %q:\n%s", rel, w, s)
			}
		}
	}

	// A non-empty output directory is refused.
	if out, err := runPackaging(t, "C", args); err == nil {
		t.Errorf("second run into the same directory succeeded:\n%s", out)
	}
}

func TestPackagingRefusesBadInput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the packaging script runs on Linux and macOS")
	}
	cases := []struct {
		name string
		edit func(sums string, a []string)
	}{
		{"version without v", func(_ string, a []string) { a[0] = "1.2.3" }},
		{"version with slash", func(_ string, a []string) { a[0] = "v1.2.3/x" }},
		{"version with two dots", func(_ string, a []string) { a[0] = "v1..2.3" }},
		{"http download url", func(_ string, a []string) { a[2] = "http://example.com/dl" }},
		{"localhost port followed by a host", func(_ string, a []string) { a[2] = "http://localhost:8.evil.example/dl" }},
		{"127.0.0.1 port with a letter", func(_ string, a []string) { a[2] = "http://127.0.0.1:1x/dl" }},
		{"localhost as a subdomain", func(_ string, a []string) { a[2] = "http://localhost.evil.example/dl" }},
		{"file download url", func(_ string, a []string) { a[2] = "file:///tmp/dl" }},
		{"download url with ampersand", func(_ string, a []string) { a[2] = "https://example.com/a&b" }},
		{"download url with pipe", func(_ string, a []string) { a[2] = "https://example.com/a|b" }},
		{"http source url", func(_ string, a []string) { a[3] = "http://example.com/src.tar.gz" }},
		{"uppercase source sha256", func(_ string, a []string) { a[4] = strings.Repeat("A", 64) }},
		{"short source sha256", func(_ string, a []string) { a[4] = strings.Repeat("5", 63) }},
		{"missing Windows line", func(sums string, _ []string) {
			b, _ := os.ReadFile(sums)
			var keep []string
			for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
				if !strings.HasSuffix(l, "pqcheck_windows_arm64.exe") {
					keep = append(keep, l)
				}
			}
			os.WriteFile(sums, []byte(strings.Join(keep, "\n")+"\n"), 0o644)
		}},
		{"no SHA256SUMS", func(sums string, _ []string) { os.Remove(sums) }},
	}
	for _, loc := range locales {
		for _, c := range cases {
			t.Run(loc+"/"+c.name, func(t *testing.T) {
				sums, args := packagingArgs(t)
				c.edit(sums, args)
				out, err := runPackaging(t, loc, args)
				if err == nil {
					t.Fatalf("accepted:\n%s", out)
				}
				if _, err := os.Stat(filepath.Join(args[5], "homebrew", "pqcheck.rb")); err == nil {
					t.Errorf("wrote a formula despite bad input")
				}
			})
		}
	}
}

func TestPackagingLocalDryRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the packaging script runs on Linux and macOS")
	}
	_, args := packagingArgs(t)
	args[0] = "v0.0.0"
	args[2] = "http://127.0.0.1:8000/download/v0.0.0"
	args[3] = "file:///tmp/pqcheck-0.0.0.tar.gz"
	if out, err := runPackaging(t, "en_US.UTF-8", args); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, dl := range []string{"http://localhost/download/v0.0.0", "http://localhost:8000/download/v0.0.0"} {
		_, args := packagingArgs(t)
		args[0], args[2] = "v0.0.0", dl
		if out, err := runPackaging(t, "C", args); err != nil {
			t.Errorf("%s refused: %v\n%s", dl, err, out)
		}
	}
}
