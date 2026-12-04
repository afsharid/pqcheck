// Package machine is the read-only view of the computer that pqcheck's
// audits share: files under a root, the environment, a runner for fixed
// read-only commands and the Windows registry. Tests replace every field.
package machine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/afsharid/pqcheck/internal/winreg"
)

// System is the machine an audit reads.
type System struct {
	GOOS string
	// Root is joined before every absolute path. It is empty on a real
	// system and a temporary directory in tests.
	Root   string
	Home   string
	Getenv func(string) string
	// Run executes one read-only command, named by absolute path, and
	// returns its standard output. When the command exits with a nonzero
	// status the output is returned with the error, and ExitCode reads the
	// status from that error.
	Run func(ctx context.Context, name string, args ...string) ([]byte, error)
	// RegRead reads one string value from the Windows registry, such as
	// RegRead(`HKLM\SOFTWARE\Mozilla\Mozilla Firefox`, "CurrentVersion").
	RegRead func(key, value string) (string, error)
}

const (
	// RunTimeout bounds one command; the process is killed after it.
	RunTimeout = 10 * time.Second
	// MaxOutput bounds the standard output kept from one command.
	MaxOutput = 1 << 20
)

var (
	ErrNotAbsolute    = errors.New("command not named by an absolute path")
	ErrOutputTooLarge = errors.New("command output larger than the limit")
)

// Real returns the running system.
func Real() System {
	home, _ := os.UserHomeDir()
	return System{
		GOOS:    runtime.GOOS,
		Home:    home,
		Getenv:  os.Getenv,
		Run:     run,
		RegRead: winreg.String,
	}
}

// childEnv is the whole environment of every command pqcheck runs.
// WG_HIDE_KEYS=always makes `wg show` print private and preshared keys as
// "(hidden)" (wg(8); docs/FACTS.md, "WireGuard"); other programs ignore it.
var childEnv = []string{"LC_ALL=C", "WG_HIDE_KEYS=always"}

// run starts name with args and nothing else from this process: no PATH,
// no inherited variables such as LD_PRELOAD (only childEnv, and on Windows
// the SYSTEMROOT os/exec adds), standard input and standard error on the
// null device, a timeout and a cap on the output it keeps.
func run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if !filepath.IsAbs(name) {
		return nil, fmt.Errorf("%s: %w", name, ErrNotAbsolute)
	}
	ctx, cancel := context.WithTimeout(ctx, RunTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = childEnv
	out := &capped{max: MaxOutput}
	cmd.Stdout = out
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	switch {
	case out.over:
		return out.buf.Bytes(), fmt.Errorf("%s: %w (%d bytes)", name, ErrOutputTooLarge, MaxOutput)
	case err != nil && ctx.Err() != nil:
		return out.buf.Bytes(), fmt.Errorf("%s: %w", name, ctx.Err())
	}
	return out.buf.Bytes(), err
}

// capped keeps the first max bytes written to it and drops the rest, so
// the command is not blocked on a full pipe.
type capped struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); len(p) > room {
		c.over = true
		c.buf.Write(p[:max(room, 0)])
		return len(p), nil
	}
	return c.buf.Write(p)
}

// ExitCode returns the exit status err carries, if it carries one.
func ExitCode(err error) (int, bool) {
	var e interface{ ExitCode() int }
	if errors.As(err, &e) {
		return e.ExitCode(), true
	}
	return 0, false
}

// Path joins p under Root.
func (s System) Path(p ...string) string {
	return filepath.Join(append([]string{s.Root}, p...)...)
}

// Exists reports whether p can be stat'ed.
func Exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// Missing reports whether stat'ing p says it does not exist. A stat that
// fails for another reason (no permission, say) is not Missing: that is no
// observation that p is absent.
func Missing(p string) bool {
	_, err := os.Stat(p)
	return errors.Is(err, fs.ErrNotExist)
}
