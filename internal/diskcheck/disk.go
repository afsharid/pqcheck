// Package diskcheck reports whether the system volume is encrypted:
// FileVault on macOS, BitLocker on Windows, LUKS on Linux. It only
// reports; it changes nothing.
package diskcheck

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/guide"
	"github.com/afsharid/pqcheck/internal/machine"
)

// Finding IDs, one per system.
const (
	IDFileVault = "disk.filevault"
	IDBitLocker = "disk.bitlocker"
	IDLUKS      = "disk.luks"
)

// limits is said in every finding's Detail.
const limits = "Only the system volume is reported; its cipher, where its key is kept, " +
	"recovery key escrow and other volumes are not inspected, and pqcheck changes nothing here."

var errRefused = errors.New("diskcheck: command not on the read-only list")

// run is the only way diskcheck starts a program. It allows exactly
// `/usr/bin/fdesetup status` and `<SystemRoot>\System32\manage-bde.exe
// -status <drive>`; anything else is refused before it starts.
func run(ctx context.Context, s machine.System, name string, args ...string) ([]byte, error) {
	switch {
	case name == fdesetup && len(args) == 1 && args[0] == "status":
	case strings.HasSuffix(strings.ToLower(name), `\system32\manage-bde.exe`) && len(args) == 2 && args[0] == "-status" && driveRe.MatchString(args[1]):
	default:
		return nil, errRefused
	}
	return s.Run(ctx, name, args...)
}

// Audit returns one finding for the system volume, or none on a system
// pqcheck has no disk check for.
func Audit(ctx context.Context, s machine.System) []finding.Finding {
	var f finding.Finding
	switch s.GOOS {
	case "darwin":
		f = fileVault(ctx, s)
	case "windows":
		f = bitLocker(ctx, s)
	case "linux":
		f = luks(s)
	default:
		return nil
	}
	f.Detail = strings.TrimSpace(f.Detail + " " + limits)
	if f.Status != finding.Protected && f.Fix == "" {
		f.Fix = guide.Fix("check the system volume by hand", "disk")
	}
	return []finding.Finding{f}
}

// clip shortens command output quoted in Detail.
func clip(b []byte) string {
	s := strings.Join(strings.Fields(string(b)), " ")
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	if s == "" {
		return "(no output)"
	}
	return s
}

func exitText(err error) string {
	if err == nil {
		return "exit 0"
	}
	if c, ok := machine.ExitCode(err); ok {
		return fmt.Sprintf("exit %d", c)
	}
	return err.Error()
}
