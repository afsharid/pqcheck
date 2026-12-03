// Package msgcheck reports the messaging apps pqcheck can find: iMessage
// on macOS and Signal Desktop. Neither app's protocol can be observed from
// outside it, so no finding is ever protected; a version below a threshold
// with a primary source is unprotected, everything else unknown.
package msgcheck

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/guide"
	"github.com/afsharid/pqcheck/internal/machine"
	"github.com/afsharid/pqcheck/internal/regfile"
)

const (
	IDiMessage = "messaging.imessage"
	IDSignal   = "messaging.signal"
)

// threshold is the first version with a post-quantum protocol, from a
// primary source (docs/FACTS.md "Messaging").
type threshold struct {
	version []int
	source  string
}

// iMessagePQ3 is the first macOS with iMessage PQ3: Apple Security
// Research, "iMessage with PQ3" (2024-02-21).
var iMessagePQ3 = []threshold{
	{[]int{14, 4}, "Apple Security Research, \"iMessage with PQ3\", 2024-02-21"},
}

// signalPQXDH is empty: Signal's PQXDH announcement (2023-09-19) names no
// Signal Desktop version (docs/FACTS.md "Messaging").
var signalPQXDH []threshold

// dpkgQuery is the only program this package runs, with fixed arguments.
const dpkgQuery = "/usr/bin/dpkg-query"

var dpkgArgs = []string{"-W", "-f=${db:Status-Abbrev} ${Version}", "signal-desktop"}

var errRefused = errors.New("msgcheck: command not on the read-only list")

func run(ctx context.Context, s machine.System, name string, args ...string) ([]byte, error) {
	if name != dpkgQuery || strings.Join(args, "\x00") != strings.Join(dpkgArgs, "\x00") {
		return nil, errRefused
	}
	return s.Run(ctx, name, args...)
}

// Audit returns the messaging findings for s.
func Audit(ctx context.Context, s machine.System) []finding.Finding {
	var out []finding.Finding
	if s.GOOS == "darwin" {
		out = append(out, iMessage(s))
	}
	out = append(out, signal(ctx, s)...)
	for i := range out {
		if out[i].Fix == "" {
			out[i].Fix = guide.Fix("keep the app and the operating system up to date", "messaging")
		}
	}
	return out
}

var versionRe = regexp.MustCompile(`^\d{1,5}(\.\d{1,9}){1,3}$`)

// parse returns the numeric parts of a dotted version, or nil.
func parse(v string) []int {
	if !versionRe.MatchString(v) {
		return nil
	}
	var n []int
	for _, p := range strings.Split(v, ".") {
		x, _ := strconv.Atoi(p)
		n = append(n, x)
	}
	return n
}

// below reports whether v is lower than t, comparing the parts t has.
func below(v, t []int) bool {
	for i, x := range t {
		y := 0
		if i < len(v) {
			y = v[i]
		}
		if y != x {
			return y < x
		}
	}
	return false
}

// belowAny returns the first threshold v is below.
func belowAny(v []int, ts []threshold) (threshold, bool) {
	for _, t := range ts {
		if v != nil && below(v, t.version) {
			return t, true
		}
	}
	return threshold{}, false
}

// xmlPlistString reads key from an XML property list. A binary plist is
// not read: that needs plutil, whose writes pqcheck has not observed
// (docs/FACTS.md "Messaging").
func xmlPlistString(file, key string) (string, error) {
	data, err := regfile.ReadFile(file, machine.MaxVersionFile)
	if err != nil {
		return "", err
	}
	if bytes.HasPrefix(data, []byte("bplist")) {
		return "", errors.New(file + " is a binary property list, which pqcheck does not read")
	}
	return machine.XMLPlistString(data, key)
}

// ver quotes a version as read, cut to 64 bytes.
func ver(v string) string {
	if len(v) > 64 {
		v = v[:64] + "…"
	}
	return fmt.Sprintf("%q", v)
}

func dotted(t []int) string {
	s := make([]string, len(t))
	for i, x := range t {
		s[i] = strconv.Itoa(x)
	}
	return strings.Join(s, ".")
}
