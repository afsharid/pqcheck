package diskcheck

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf16"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/guide"
	"github.com/afsharid/pqcheck/internal/machine"
)

// manage-bde -status <drive> reports a volume's "Conversion status" and
// "Protection status" (Microsoft Learn, manage-bde status; docs/FACTS.md,
// "BitLocker"). The English values below are the ones pqcheck accepts;
// any other value, another language or an access error is unknown.
const (
	protectionOn  = "Protection On"
	protectionOff = "Protection Off"
	fullyEnc      = "Fully Encrypted"
	fullyDec      = "Fully Decrypted"
)

var driveRe = regexp.MustCompile(`^[A-Za-z]:$`)

func bitLocker(ctx context.Context, s machine.System) finding.Finding {
	f := finding.Finding{ID: IDBitLocker, Title: "BitLocker on the system volume", Status: finding.Unknown}
	root, drive := s.Getenv("SystemRoot"), s.Getenv("SystemDrive")
	if !winAbs(s, root) || !driveRe.MatchString(drive) {
		f.Detail = fmt.Sprintf("SystemRoot %q or SystemDrive %q is not in a form pqcheck uses.", root, drive)
		return f
	}
	bin := strings.TrimRight(root, `\/`) + `\System32\manage-bde.exe`
	f.Client = bin
	if !machine.Exists(s.Path(bin)) {
		f.Detail = bin + " not found."
		return f
	}
	out, err := run(ctx, s, bin, "-status", drive)
	text := decode(out)
	conv, prot := field(text, "Conversion Status"), field(text, "Protection Status")
	ev := fmt.Sprintf("manage-bde -status %s: Conversion Status: %s; Protection Status: %s", drive, conv, prot)
	switch {
	case err == nil && prot == protectionOn && conv == fullyEnc:
		f.Status = finding.Protected
		f.Evidence = ev
	case err == nil && prot == protectionOff && conv == fullyDec:
		f.Status = finding.Unprotected
		f.Evidence = ev
		f.Fix = guide.Fix("turn on BitLocker or Device Encryption for the system drive", "disk")
	case conv != "" || prot != "":
		f.Detail = fmt.Sprintf("%s (%s) is not a state pqcheck judges (it judges %q with %q, and %q with %q).", ev, exitText(err), protectionOn, fullyEnc, protectionOff, fullyDec)
	default:
		f.Detail = fmt.Sprintf("`manage-bde -status %s` printed %q (%s). manage-bde needs an administrator, and pqcheck reads its English output only.", drive, clip([]byte(text)), exitText(err))
	}
	return f
}

// winAbs reports whether p is a drive-absolute Windows path, or, in tests
// (Root set), a path with a leading slash.
func winAbs(s machine.System, p string) bool {
	if len(p) >= 3 && driveRe.MatchString(p[:2]) && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	return s.Root != "" && strings.HasPrefix(p, "/")
}

// decode returns out as text; console programs on Windows may write
// UTF-16LE, which shows as NUL bytes.
func decode(out []byte) string {
	if !bytes.Contains(out, []byte{0}) {
		return string(out)
	}
	out = bytes.TrimPrefix(out, []byte{0xff, 0xfe})
	u := make([]uint16, len(out)/2)
	for i := range u {
		u[i] = uint16(out[2*i]) | uint16(out[2*i+1])<<8
	}
	return string(utf16.Decode(u))
}

// field returns the value after "name:" on the first line that has it,
// with runs of white space made one space; "" when no line has it.
func field(text, name string) string {
	for _, line := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.Join(strings.Fields(v), " ")
		}
	}
	return ""
}
