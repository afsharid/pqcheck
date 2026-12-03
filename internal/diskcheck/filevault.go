package diskcheck

import (
	"context"
	"fmt"
	"strings"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/guide"
	"github.com/afsharid/pqcheck/internal/machine"
)

// fdesetup(8): "Some status related commands can be run from a non-root
// session"; "The status command will indicate if FileVault is On or Off."
// This Mac printed "FileVault is On." and exited 0. The man page gives no
// exit status for `status` (it gives 1 for Off under `isactive`), so Off is
// taken with exit 0 or 1 (docs/FACTS.md, "FileVault").
const fdesetup = "/usr/bin/fdesetup"

const (
	fileVaultOn  = "FileVault is On."
	fileVaultOff = "FileVault is Off."
)

func fileVault(ctx context.Context, s machine.System) finding.Finding {
	f := finding.Finding{ID: IDFileVault, Title: "FileVault on the system volume", Status: finding.Unknown, Client: fdesetup}
	if !machine.Exists(s.Path(fdesetup)) {
		f.Detail = fdesetup + " not found."
		return f
	}
	out, err := run(ctx, s, fdesetup, "status")
	text := strings.TrimSpace(string(out))
	code, hasCode := machine.ExitCode(err)
	switch {
	case err == nil && text == fileVaultOn:
		f.Status = finding.Protected
		f.Evidence = "fdesetup status: " + text
	case (err == nil || hasCode && code == 1) && text == fileVaultOff:
		f.Status = finding.Unprotected
		f.Evidence = "fdesetup status: " + text + " (" + exitText(err) + ")"
		f.Fix = guide.Fix("turn on FileVault in System Settings, Privacy & Security", "disk")
		f.Detail = "On a Mac with Apple silicon or a T2 chip the data is encrypted even with FileVault off, but it is not tied to your login password (Apple, \"Protect data on your Mac with FileVault\")."
	default:
		f.Detail = fmt.Sprintf("`fdesetup status` printed %q (%s), which is neither %q nor %q.", clip(out), exitText(err), fileVaultOn, fileVaultOff)
	}
	return f
}
