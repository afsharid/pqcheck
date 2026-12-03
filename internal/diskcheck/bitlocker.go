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
	if machine.IsNetwork(s, root) {
		f.Detail = fmt.Sprintf("SystemRoot %q is a network path, which audit does not open.", root)
		return f
	}
	if !machine.IsAbs(s, root) || hasDotDot(root) || !driveRe.MatchString(drive) {
		f.Detail = fmt.Sprintf("SystemRoot %q or SystemDrive %q is not in a form pqcheck uses.", root, drive)
		return f
	}
	// The environment can be changed by whoever starts pqcheck; the
	// registry value is the machine's own. When it can be read and
	// differs, manage-bde is not run from the environment's directory.
	if s.RegRead != nil {
		if reg, err := s.RegRead(regCurrentVersion, "SystemRoot"); err == nil && !sameDir(reg, root) {
			f.Detail = fmt.Sprintf("SystemRoot %q differs from the registry's %q, so pqcheck does not run manage-bde.", root, reg)
			return f
		}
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

// regCurrentVersion holds the machine's SystemRoot value (docs/FACTS.md,
// "Disk encryption: Windows BitLocker").
const regCurrentVersion = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`

// hasDotDot reports whether p has a ".." element.
func hasDotDot(p string) bool {
	for _, e := range strings.FieldsFunc(p, func(r rune) bool { return r == '\\' || r == '/' }) {
		if e == ".." {
			return true
		}
	}
	return false
}

// sameDir compares two Windows directories ignoring case and trailing
// separators.
func sameDir(a, b string) bool {
	return strings.EqualFold(strings.TrimRight(a, `\/`), strings.TrimRight(b, `\/`))
}

// decode returns out as text; console programs on Windows may write
// UTF-16LE, which shows as NUL bytes. Output with a NUL but an odd byte
// count is not UTF-16LE and decodes to "", so it is judged unknown.
func decode(out []byte) string {
	if !bytes.Contains(out, []byte{0}) {
		return string(out)
	}
	if len(out)%2 != 0 {
		return ""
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
