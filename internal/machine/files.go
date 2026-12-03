package machine

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"strings"

	"github.com/afsharid/pqcheck/internal/regfile"
)

// Plutil is macOS's property list tool. PlistString runs it only as
// `plutil -extract <key> raw -o - <file>`, which prints one value and, in a
// sandbox that kills any file write, wrote nothing (docs/FACTS.md,
// "plutil writes").
const Plutil = "/usr/bin/plutil"

// Runner starts one program. Each package passes its own allow-listed
// runner, so a command the package did not list is refused before it
// starts.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// PlutilExtract reports whether name and args are exactly
// `/usr/bin/plutil -extract <key> raw -o - <absolute file>`, the only plutil
// call PlistString makes. A key or file starting with "-" is refused.
func PlutilExtract(name string, args []string) bool {
	return name == Plutil && len(args) == 6 && args[0] == "-extract" &&
		args[1] != "" && !strings.HasPrefix(args[1], "-") &&
		args[2] == "raw" && args[3] == "-o" && args[4] == "-" && strings.HasPrefix(args[5], "/")
}

// MaxVersionFile bounds the files read for a version: an Info.plist, a
// snap.yaml. Files are opened only if they are regular files, so a FIFO
// put in their place does not block the audit.
const MaxVersionFile = 4 << 20

// PlistString reads one top-level string key from a property list. XML
// plists are parsed here; binary ones go to plutil through run, which must
// allow PlutilExtract.
func PlistString(ctx context.Context, run Runner, file, key string) (string, error) {
	data, err := regfile.ReadFile(file, MaxVersionFile)
	if err != nil {
		return "", err
	}
	if bytes.HasPrefix(data, []byte("bplist")) {
		out, err := run(ctx, Plutil, "-extract", key, "raw", "-o", "-", file)
		return strings.TrimSpace(string(out)), err
	}
	return XMLPlistString(data, key)
}

// XMLPlistString reads one top-level string key from an XML plist.
func XMLPlistString(data []byte, key string) (string, error) {
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Strict = false
	depth, lastKey := 0, ""
	for {
		tok, err := d.Token()
		if err != nil {
			return "", errors.New("key " + key + " not found")
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			if depth != 3 {
				continue
			}
			var text string
			if err := d.DecodeElement(&text, &t); err != nil {
				return "", err
			}
			depth--
			if t.Name.Local == "key" {
				lastKey = text
				continue
			}
			if lastKey == key && t.Name.Local == "string" {
				return strings.TrimSpace(text), nil
			}
			lastKey = ""
		case xml.EndElement:
			depth--
		}
	}
}

// DebianUpstream reduces a dpkg version to the program's own version.
// Debian Policy §5.6.12: the format is [epoch:]upstream_version[-debian_revision],
// the epoch is an unsigned integer, and the revision starts after the last
// hyphen. Inside upstream_version, packagers append "+…" or "~…" (for
// example Ubuntu's "161.0+build1"); pqcheck keeps the part before the first
// "+" or "~". A "+really" version (Policy §5.6.12.1, "2.3+really2.2" is
// really 2.2) is returned whole, so it does not parse and stays unknown.
// See docs/FACTS.md, "Reading browser versions".
func DebianUpstream(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.Index(v, ":"); i >= 0 {
		if strings.Trim(v[:i], "0123456789") != "" || i == 0 {
			return v
		}
		v = v[i+1:]
	}
	if i := strings.LastIndex(v, "-"); i >= 0 {
		v = v[:i]
	}
	if strings.Contains(v, "really") {
		return v
	}
	if i := strings.IndexAny(v, "+~"); i >= 0 {
		v = v[:i]
	}
	return v
}

// SnapUpstream drops a "-release" suffix from a snap's version: line.
func SnapUpstream(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.Index(v, "-"); i >= 0 {
		v = v[:i]
	}
	return v
}

// SnapVersion reads the version: line of a snap's meta/snap.yaml.
func SnapVersion(file string) (string, error) {
	data, err := regfile.ReadFile(file, MaxVersionFile)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "version:"); ok {
			return strings.Trim(strings.TrimSpace(v), `'"`), nil
		}
	}
	return "", errors.New("no version in " + file)
}
