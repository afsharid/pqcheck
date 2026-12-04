//go:build windows

package sshcheck

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"unicode/utf16"
)

// printArgsEnv makes the test binary, started again by
// TestShellArgWindowsRoundTrip, write its arguments as JSON to the file it
// names and exit, instead of running tests.
const printArgsEnv = "PQCHECK_TEST_PRINT_ARGS"

func init() {
	if out := os.Getenv(printArgsEnv); out != "" {
		b, _ := json.Marshal(os.Args[1:])
		if err := os.WriteFile(out, b, 0o600); err != nil {
			os.Exit(2)
		}
		os.Exit(0)
	}
}

// R3 of the review-1 audit, Windows side: the undo hint, pasted into cmd
// and into PowerShell with the test binary in place of pqcheck, passes the
// path as one argument, unchanged. Paths the hint does not print are not
// run. A shell that is not there skips its half.
func TestShellArgWindowsRoundTrip(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(exe, `"'`) {
		t.Skipf("the test binary's path %s needs quoting this test does not do", exe)
	}
	shells := map[string]func(line string) *exec.Cmd{
		"cmd": func(line string) *exec.Cmd {
			p, err := exec.LookPath("cmd")
			if err != nil {
				return nil
			}
			c := exec.Command(p)
			// /s: cmd strips the first and the last quote and runs the rest
			// as typed.
			c.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd.exe /d /s /c "` + line + `"`}
			return c
		},
		"powershell": func(line string) *exec.Cmd {
			p, err := exec.LookPath("powershell")
			if err != nil {
				return nil
			}
			u := utf16.Encode([]rune("& " + line))
			b := make([]byte, 2*len(u))
			for i, v := range u {
				binary.LittleEndian.PutUint16(b[2*i:], v)
			}
			return exec.Command(p, "-NoProfile", "-NonInteractive", "-EncodedCommand", base64.StdEncoding.EncodeToString(b))
		},
	}
	for name, mk := range shells {
		t.Run(name, func(t *testing.T) {
			if mk("x") == nil {
				t.Skipf("no %s", name)
			}
			for _, c := range shellArgCases {
				if c.want == "" {
					continue
				}
				arg, ok := shellArg(c.path, "windows")
				if !ok {
					t.Errorf("%q: not printed", c.path)
					continue
				}
				// pqcheck fix --undo --ssh <arg>, with the test binary as pqcheck.
				line := `"` + exe + `" fix --undo --ssh ` + arg
				if name == "powershell" {
					line = `'` + exe + `' fix --undo --ssh ` + arg
				}
				out := filepath.Join(t.TempDir(), "args.json")
				cmd := mk(line)
				cmd.Env = append(os.Environ(), printArgsEnv+"="+out)
				if b, err := cmd.CombinedOutput(); err != nil {
					t.Errorf("%q: %s ran %s: %v\n%s", c.path, name, line, err, b)
					continue
				}
				var got []string
				if err := json.Unmarshal([]byte(readStr(t, out)), &got); err != nil {
					t.Errorf("%q: %s: no arguments written: %v", c.path, name, err)
					continue
				}
				if want := []string{"fix", "--undo", "--ssh", c.path}; !slices.Equal(got, want) {
					t.Errorf("%q: %s passed %q, want %q", c.path, name, got, want)
				}
			}
		})
	}
}
