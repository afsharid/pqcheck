package machine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRunRefusesRelativeName(t *testing.T) {
	for _, name := range []string{"sh", "bin/sh", "./sh", ""} {
		if _, err := Real().Run(context.Background(), name); !errors.Is(err, ErrNotAbsolute) {
			t.Errorf("%q: got %v", name, err)
		}
	}
}

type exitErr int

func (e exitErr) Error() string { return "exit" }
func (e exitErr) ExitCode() int { return int(e) }

func TestExitCode(t *testing.T) {
	if c, ok := ExitCode(exitErr(1)); !ok || c != 1 {
		t.Errorf("got %d, %v", c, ok)
	}
	if c, ok := ExitCode(errors.Join(errors.New("x"), exitErr(3))); !ok || c != 3 {
		t.Errorf("wrapped: got %d, %v", c, ok)
	}
	if _, ok := ExitCode(errors.New("x")); ok {
		t.Error("plain error has an exit code")
	}
	if _, ok := ExitCode(nil); ok {
		t.Error("nil has an exit code")
	}
}

func TestCapped(t *testing.T) {
	c := &capped{max: 5}
	for _, p := range []string{"ab", "cd", "efg", "h"} {
		if n, err := c.Write([]byte(p)); n != len(p) || err != nil {
			t.Fatalf("Write(%q) = %d, %v", p, n, err)
		}
	}
	if c.buf.String() != "abcde" || !c.over {
		t.Fatalf("kept %q, over %v", c.buf.String(), c.over)
	}
	c = &capped{max: 4}
	c.Write([]byte("abcd"))
	if c.over || c.buf.String() != "abcd" {
		t.Fatalf("exactly max: kept %q, over %v", c.buf.String(), c.over)
	}
}

func TestPathAndExists(t *testing.T) {
	root := t.TempDir()
	s := System{Root: root}
	p := s.Path("/a", "b")
	if p != filepath.Join(root, "a", "b") {
		t.Fatalf("Path = %q", p)
	}
	if Exists(p) {
		t.Fatal("missing file exists")
	}
	os.MkdirAll(filepath.Dir(p), 0o700)
	os.WriteFile(p, nil, 0o600)
	if !Exists(p) {
		t.Fatal("file does not exist")
	}
}

func TestXMLPlistString(t *testing.T) {
	const doc = `<?xml version="1.0"?><plist version="1.0"><dict>
<key>Inner</key><dict><key>ProductVersion</key><string>1.0</string></dict>
<key>ProductVersion</key><string> 15.4.1 </string>
</dict></plist>`
	if v, err := XMLPlistString([]byte(doc), "ProductVersion"); err != nil || v != "15.4.1" {
		t.Fatalf("got %q, %v", v, err)
	}
	if _, err := XMLPlistString([]byte(doc), "Missing"); err == nil {
		t.Fatal("missing key found")
	}
	if _, err := XMLPlistString([]byte("garbage"), "ProductVersion"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("garbage: %v", err)
	}
}

func TestPlistString(t *testing.T) {
	dir := t.TempDir()
	xmlFile, binFile := filepath.Join(dir, "x.plist"), filepath.Join(dir, "b.plist")
	os.WriteFile(xmlFile, []byte(`<plist><dict><key>K</key><string>1.2</string></dict></plist>`), 0o600)
	os.WriteFile(binFile, []byte("bplist00\x00"), 0o600)
	var calls [][]string
	errDenied := errors.New("not allowed")
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, append([]string{name}, args...))
		if !PlutilExtract(name, args) {
			return nil, errDenied
		}
		return []byte("3.4\n"), nil
	}
	if v, err := PlistString(context.Background(), run, xmlFile, "K"); err != nil || v != "1.2" || len(calls) != 0 {
		t.Fatalf("xml: %q %v %q", v, err, calls)
	}
	v, err := PlistString(context.Background(), run, binFile, "K")
	if len(calls) != 1 || calls[0][len(calls[0])-1] != binFile {
		t.Fatalf("binary: %q", calls)
	}
	// plutil exists only on macOS and takes only a file starting with "/"
	// (PlutilExtract). On a Windows host the temporary directory is a drive
	// path, so the allow list refuses the call there.
	if runtime.GOOS == "windows" {
		if !errors.Is(err, errDenied) || v != "" {
			t.Fatalf("binary on a Windows host: %q %v", v, err)
		}
	} else if err != nil || v != "3.4" {
		t.Fatalf("binary: %q %v", v, err)
	}
}

// A drive path, a UNC path or a relative file is never handed to plutil.
func TestPlutilExtractRefusesWindowsPaths(t *testing.T) {
	for _, f := range []string{`C:\a\Info.plist`, `c:/a/Info.plist`, `\\server\share\Info.plist`, `\\?\C:\a`, `\a\Info.plist`, "Info.plist"} {
		if PlutilExtract(Plutil, []string{"-extract", "K", "raw", "-o", "-", f}) {
			t.Errorf("%s allowed", f)
		}
	}
}

func TestPlutilExtract(t *testing.T) {
	if !PlutilExtract(Plutil, []string{"-extract", "K", "raw", "-o", "-", "/a/Info.plist"}) {
		t.Fatal("the one allowed form refused")
	}
	for _, c := range [][]string{
		{"-extract", "K", "raw", "-o", "/tmp/x", "/a"}, {"-extract", "K", "raw", "-o", "-", "a"},
		{"-extract", "-o", "raw", "-o", "-", "/a"}, {"-extract", "", "raw", "-o", "-", "/a"},
		{"-insert", "K", "raw", "-o", "-", "/a"}, {"-extract", "K", "xml1", "-o", "-", "/a"},
		{"-extract", "K", "raw", "-o", "-", "/a", "/b"}, {"-convert", "binary1", "/a"},
	} {
		if PlutilExtract(Plutil, c) {
			t.Errorf("%q allowed", c)
		}
	}
	if PlutilExtract("/tmp/plutil", []string{"-extract", "K", "raw", "-o", "-", "/a"}) {
		t.Error("another plutil allowed")
	}
}
