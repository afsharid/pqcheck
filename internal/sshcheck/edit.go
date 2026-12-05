package sshcheck

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// errEdit reports a config pqcheck will not edit automatically.
var errEdit = errors.New("pqcheck does not edit this config automatically")

const utf8BOM = "\xef\xbb\xbf"

// kexLine is the line pqcheck adds or the value it writes: the hybrids
// first, every other name in the order the client already uses.
func kexLine(hybrids []string) string { return "KexAlgorithms ^" + strings.Join(hybrids, ",") }

// newConfig is the file pqcheck creates when the client reads none.
func newConfig(hybrids []string) []byte {
	return []byte("Host *\n    " + kexLine(hybrids) + "\n")
}

// configLine is one line of a config file with its own line ending.
type configLine struct {
	text string // without the ending
	end  string // "\r\n", "\n" or "" (last line without one)
}

func splitLines(b []byte) []configLine {
	var out []configLine
	s := string(b)
	for s != "" {
		i := strings.IndexByte(s, '\n')
		if i < 0 {
			out = append(out, configLine{s, ""})
			break
		}
		l := configLine{s[:i], "\n"}
		if strings.HasSuffix(l.text, "\r") {
			l.text, l.end = l.text[:len(l.text)-1], "\r\n"
		}
		out = append(out, l)
		s = s[i+1:]
	}
	return out
}

func joinLines(ls []configLine) []byte {
	var b bytes.Buffer
	for _, l := range ls {
		b.WriteString(l.text + l.end)
	}
	return b.Bytes()
}

// keyword splits a config line into its keyword (lower case), the byte
// offset where the value starts, and the value text. ok is false for a
// blank or comment line.
func keyword(text string) (kw string, valueAt int, ok bool) {
	i := 0
	for i < len(text) && (text[i] == ' ' || text[i] == '\t') {
		i++
	}
	if i == len(text) || text[i] == '#' {
		return "", 0, false
	}
	j := i
	for j < len(text) && text[j] != ' ' && text[j] != '\t' && text[j] != '=' {
		j++
	}
	kw = strings.ToLower(text[i:j])
	k := j
	for k < len(text) && (text[k] == ' ' || text[k] == '\t') {
		k++
	}
	if k < len(text) && text[k] == '=' {
		k++
		for k < len(text) && (text[k] == ' ' || text[k] == '\t') {
			k++
		}
	}
	return kw, k, true
}

// hostAppliesToDefault reports whether a Host line's patterns cover every
// host without its own block: at least one "*" and no other positive
// pattern (negations only narrow it).
func hostAppliesToDefault(value string) bool {
	star := false
	for _, p := range strings.Fields(value) {
		if strings.HasPrefix(p, "#") {
			break
		}
		switch {
		case p == "*":
			star = true
		case strings.HasPrefix(p, "!"):
		default:
			return false
		}
	}
	return star
}

// editConfig returns old with the hybrids put first for hosts without
// their own settings, changing as few bytes as it can, and a one-line
// description of the change.
//
// The first KexAlgorithms value OpenSSH obtains wins. In this file a value
// applies to the default when it comes before any Host or Match line, or
// in a Host block whose patterns are "*" plus negations. If such a line
// exists, its value is rewritten in place: the hybrids in front of its
// names, its "^" kept. Otherwise one line is added at the end: as a plain
// line when the file has no Host or Match line, inside a trailing
// "Host *" block, or in a new "Host *" block. Named blocks that come
// earlier keep winning for their hosts. A Match block, an Include, or a
// line pqcheck cannot read may still set the default first; the client
// decides afterwards (Fixer.Apply), not this function.
func editConfig(old []byte, hybrids []string) ([]byte, string, error) {
	if len(old) == 0 {
		return newConfig(hybrids), "add a Host * block with " + kexLine(hybrids), nil
	}
	bom := ""
	body := old
	if bytes.HasPrefix(body, []byte(utf8BOM)) {
		bom, body = utf8BOM, body[len(utf8BOM):]
	}
	lines := splitLines(body)
	eol := "\n"
	if bytes.Contains(body, []byte("\r\n")) {
		eol = "\r\n"
	}

	inDefault, sawBlock, lastIsStar := true, false, false
	indent := ""
	target := -1
	for i, l := range lines {
		kw, at, ok := keyword(l.text)
		if !ok {
			continue
		}
		if strings.ContainsAny(l.text[:at], `"'`) {
			norm := strings.ToLower(strings.NewReplacer(`"`, "", "'", "").Replace(l.text))
			norm = strings.TrimLeft(norm, " \t=")
			for _, k := range []string{"host", "match", "kexalgorithms"} {
				if strings.HasPrefix(norm, k) {
					return nil, "", fmt.Errorf("%w: line %d quotes its keyword", errEdit, i+1)
				}
			}
			continue
		}
		switch kw {
		case "host":
			sawBlock = true
			inDefault = hostAppliesToDefault(l.text[at:])
			lastIsStar = inDefault
			indent = ""
		case "match":
			sawBlock, inDefault, lastIsStar = true, false, false
			indent = ""
		case "kexalgorithms":
			if inDefault && target < 0 {
				target = i
			}
		}
		if kw != "host" && kw != "match" && sawBlock {
			if n := len(l.text) - len(strings.TrimLeft(l.text, " \t")); n > 0 {
				indent = l.text[:n]
			}
		}
	}

	if target >= 0 {
		l := lines[target]
		_, at, _ := keyword(l.text)
		value := l.text[at:]
		end := strings.IndexAny(value, " \t")
		if end < 0 {
			end = len(value)
		}
		token, rest := value[:end], value[end:]
		if strings.ContainsAny(token, `"'\`) || token == "" {
			return nil, "", fmt.Errorf("%w: line %d has a KexAlgorithms value pqcheck cannot read", errEdit, target+1)
		}
		caret := ""
		switch token[0] {
		case '+', '-':
			return nil, "", fmt.Errorf("%w: line %d (%s) adds to or removes from the default list; put %s there by hand", errEdit, target+1, strings.TrimSpace(l.text), strings.Join(hybrids, ","))
		case '^':
			caret, token = "^", token[1:]
		}
		names := []string{}
		names = append(names, hybrids...)
		for _, n := range strings.Split(token, ",") {
			if strings.ContainsAny(n, "*?!") {
				return nil, "", fmt.Errorf("%w: line %d uses a pattern in KexAlgorithms", errEdit, target+1)
			}
			if n != "" && !contains(names, n) {
				names = append(names, n)
			}
		}
		lines[target].text = l.text[:at] + caret + strings.Join(names, ",") + rest
		return append([]byte(bom), joinLines(lines)...), fmt.Sprintf("put %s first in the KexAlgorithms line %d", strings.Join(hybrids, ","), target+1), nil
	}

	out := append([]byte(bom), body...)
	if !bytes.HasSuffix(body, []byte("\n")) {
		out = append(out, eol...)
	}
	switch {
	case !sawBlock:
		out = append(out, kexLine(hybrids)+eol...)
		return out, "add " + kexLine(hybrids) + " at the end", nil
	case lastIsStar:
		if indent == "" {
			indent = "    "
		}
		out = append(out, indent+kexLine(hybrids)+eol...)
		return out, "add " + kexLine(hybrids) + " to the last Host * block", nil
	}
	out = append(out, eol+"Host *"+eol+"    "+kexLine(hybrids)+eol...)
	return out, "add a Host * block with " + kexLine(hybrids) + " at the end", nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// literalHosts returns the host names of Host lines that hold no pattern
// character, in file order, each once: the hosts whose own settings
// Fixer.Apply checks stay as they were.
func literalHosts(b []byte) (names []string, negated map[string]bool) {
	negated = map[string]bool{}
	for _, l := range splitLines(bytes.TrimPrefix(b, []byte(utf8BOM))) {
		kw, at, ok := keyword(l.text)
		if !ok || kw != "host" {
			continue
		}
		for _, p := range strings.Fields(l.text[at:]) {
			if strings.HasPrefix(p, "#") {
				break
			}
			if strings.ContainsAny(p, "*?!\"'\\,") || !validHost(p) || contains(names, p) {
				continue
			}
			names = append(names, p)
		}
	}
	return names, negated
}
