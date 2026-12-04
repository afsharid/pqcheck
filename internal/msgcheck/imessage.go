package msgcheck

import (
	"context"
	"fmt"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/guide"
	"github.com/afsharid/pqcheck/internal/machine"
)

const (
	messagesApp   = "/System/Applications/Messages.app"
	systemVersion = "/System/Library/CoreServices/SystemVersion.plist"
)

const iMessageLimits = "Apple turns PQ3 on per conversation when every device in it supports PQ3. pqcheck cannot see whether iMessage is signed in, which protocol a conversation uses, or the other side's devices."

func iMessage(ctx context.Context, s machine.System) finding.Finding {
	app := s.Path(messagesApp)
	f := finding.Finding{ID: IDiMessage, Title: "iMessage post-quantum protocol (PQ3)", Status: finding.Unknown, Client: app}
	if !machine.Exists(app) {
		f.Client = ""
		f.Detail = messagesApp + " not found. " + iMessageLimits
		// Absent only when stat says it does not exist, not when it failed.
		f.Absent = machine.Missing(app)
		return f
	}
	plist := s.Path(systemVersion)
	mv, err := plistString(ctx, s, plist, "ProductVersion")
	if err != nil {
		f.Detail = fmt.Sprintf("pqcheck could not read the macOS version: %v. %s", err, iMessageLimits)
		return f
	}
	f.Version = "macOS " + mv
	f.Evidence = fmt.Sprintf("macOS %s (ProductVersion in %s)", ver(mv), plist)
	v := parse(mv)
	if t, ok := belowAny(v, iMessagePQ3); ok {
		f.Status = finding.Unprotected
		f.Detail = fmt.Sprintf("iMessage PQ3 needs macOS %s or later (%s). %s", dotted(t.version), t.source, iMessageLimits)
		f.Fix = guide.Fix("update macOS", "messaging")
		return f
	}
	if v == nil {
		f.Detail = "pqcheck could not parse the macOS version. " + iMessageLimits
		return f
	}
	f.Detail = fmt.Sprintf("This macOS supports PQ3 (from macOS %s, %s), but a version number is not an observation. %s",
		dotted(iMessagePQ3[0].version), iMessagePQ3[0].source, iMessageLimits)
	return f
}
