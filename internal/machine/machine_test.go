package machine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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
