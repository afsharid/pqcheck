package machine

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsAbs(t *testing.T) {
	for _, c := range []struct {
		goos, root, dir string
		want            bool
	}{
		{"linux", "", "/usr/bin", true}, {"linux", "", "bin", false}, {"linux", "", "", false},
		{"linux", "", "//usr/bin", true}, {"darwin", "", "~/bin", false},
		{"windows", "", `C:\Windows`, true}, {"windows", "", "c:/x", true}, {"windows", "", `C:\x`, true},
		{"windows", "", `\\server\share\x`, false}, {"windows", "", "//server/share/x", false},
		{"windows", "", `\\?\C:\x`, false}, {"windows", "", `\\.\pipe\x`, false}, {"windows", "", `\/server/x`, false},
		{"windows", "", `C:x`, false}, {"windows", "", "x", false}, {"windows", "", `\x`, false}, {"windows", "", "/x", false},
		{"windows", "", `"C:\Program Files\x"`, false}, {"windows", "", "1:/x", false},
		{"windows", "/r", "/x", true}, {"windows", "/r", "//server/share", false}, {"windows", "/r", `\\server\share`, false},
	} {
		if got := IsAbs(System{GOOS: c.goos, Root: c.root}, c.dir); got != c.want {
			t.Errorf("%s %q root %q: %v", c.goos, c.dir, c.root, got)
		}
	}
}

func TestIsNetwork(t *testing.T) {
	for _, c := range []struct {
		goos, p string
		want    bool
	}{
		{"windows", `\\server\share`, true}, {"windows", "//server/share", true}, {"windows", `\\?\UNC\s\x`, true},
		{"windows", `\\.\C:\x`, true}, {"windows", `/\x`, true}, {"windows", `C:\x`, false}, {"windows", `\x`, false},
		{"windows", "", false}, {"linux", "//server/share", false}, {"darwin", `\\x`, false},
	} {
		if got := IsNetwork(System{GOOS: c.goos}, c.p); got != c.want {
			t.Errorf("%s %q: %v", c.goos, c.p, got)
		}
	}
}

// A network PATH entry is skipped before anything is stat'ed: with Root
// set, the entry would otherwise be found under the test root.
func TestExecutablesSkipsNetworkPath(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"server/share", "bin"} {
		p := filepath.Join(root, d, "tool.exe")
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	s := System{GOOS: "windows", Root: root, Getenv: func(k string) string {
		if k == "PATH" {
			return `//server/share;\\server\share;/bin`
		}
		return ""
	}}
	got := Executables(s, "tool", 4)
	if len(got) != 1 || filepath.ToSlash(got[0]) != "/bin/tool.exe" {
		t.Fatalf("got %q", got)
	}
}
