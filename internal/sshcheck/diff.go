package sshcheck

import (
	"fmt"
	"strings"

	"github.com/afsharid/pqcheck/internal/report"
)

// unifiedDiff returns a unified diff of old and new with three lines of
// context. An absent old file is shown against /dev/null. pqcheck's edits
// change one place of a file, so one hunk is cut from the common prefix and
// suffix. Line endings are not shown; a last line without one is marked
// "\ No newline at end of file", as diff(1) does.
func unifiedDiff(name string, old []byte, existed bool, new []byte) string {
	a, b := splitLines(old), splitLines(new)
	if !existed {
		a = nil
	}
	p := 0
	for p < len(a) && p < len(b) && a[p] == b[p] {
		p++
	}
	s := 0
	for s < len(a)-p && s < len(b)-p && a[len(a)-1-s] == b[len(b)-1-s] {
		s++
	}
	if p == len(a) && p == len(b) {
		return ""
	}
	const ctx = 3
	start := max(p-ctx, 0)
	aEnd := min(len(a)-s+ctx, len(a))
	bEnd := min(len(b)-s+ctx, len(b))

	var w strings.Builder
	// The path and the lines can hold control characters (a home's name,
	// a comment): both are escaped for the terminal, a TAB in a line
	// excepted. The file pqcheck writes keeps its own bytes.
	name = report.Escape(name)
	from := "a/" + strings.TrimPrefix(name, "/")
	if !existed {
		from = "/dev/null"
	}
	fmt.Fprintf(&w, "--- %s\n+++ b/%s\n", from, strings.TrimPrefix(name, "/"))
	fmt.Fprintf(&w, "@@ -%s +%s @@\n", hunkRange(start, aEnd-start), hunkRange(start, bEnd-start))
	line := func(mark string, l configLine) {
		w.WriteString(mark + escapeLine(l.text) + "\n")
		if l.end == "" {
			w.WriteString("\\ No newline at end of file\n")
		}
	}
	for i := start; i < p; i++ {
		line(" ", a[i])
	}
	for i := p; i < len(a)-s; i++ {
		line("-", a[i])
	}
	for i := p; i < len(b)-s; i++ {
		line("+", b[i])
	}
	for i := len(b) - s; i < bEnd; i++ {
		line(" ", b[i])
	}
	return w.String()
}

func hunkRange(start, n int) string {
	if n == 0 {
		return fmt.Sprintf("%d,0", start)
	}
	if n == 1 {
		return fmt.Sprintf("%d", start+1)
	}
	return fmt.Sprintf("%d,%d", start+1, n)
}

// escapeLine is report.Escape for a config line, which keeps its TABs.
func escapeLine(s string) string {
	parts := strings.Split(s, "\t")
	for i, p := range parts {
		parts[i] = report.Escape(p)
	}
	return strings.Join(parts, "\t")
}
