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

// beforeComment returns the part of a config line's value before a
// comment: a "#" that starts a field (at the start or after a space or a
// tab), the way OpenSSH ends its reading of the line.
func beforeComment(v string) string {
	for i := 0; i < len(v); i++ {
		if v[i] == '#' && (i == 0 || v[i-1] == ' ' || v[i-1] == '\t') {
			return v[:i]
		}
	}
	return v
}

// lineAllowlist splits a config line into its keyword (lower case) and
// the byte offset where the value starts, the strict way editConfig
// needs it: every line is either blank or a comment (kw is "") or is
// "[whitespace] keyword (whitespace or =) value" where the keyword is
// ASCII letters and digits only and the value — before any comment — is
// not empty. Anything else is err: OpenSSH may read the line, but
// pqcheck will not guess how.
func lineAllowlist(text string) (kw string, valueAt int, err error) {
	i := 0
	for i < len(text) && (text[i] == ' ' || text[i] == '\t') {
		i++
	}
	if i == len(text) || text[i] == '#' {
		return "", 0, nil
	}
	j := i
	for j < len(text) && (text[j] >= 'a' && text[j] <= 'z' || text[j] >= 'A' && text[j] <= 'Z' || text[j] >= '0' && text[j] <= '9') {
		j++
	}
	if j == i {
		return "", 0, fmt.Errorf("does not start with a keyword of letters and digits")
	}
	if j < len(text) && text[j] != ' ' && text[j] != '\t' && text[j] != '=' {
		return "", 0, fmt.Errorf("has %q after the keyword, not a space, tab or '='", text[j])
	}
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
	if k < len(text) && text[k] == '=' {
		return "", 0, fmt.Errorf("has a second '='")
	}
	if strings.Trim(beforeComment(text[k:]), " \t") == "" {
		return "", 0, fmt.Errorf("has no value")
	}
	return strings.ToLower(text[i:j]), k, nil
}

// editConfig returns old with the hybrids put first for hosts without
// their own settings, changing as few bytes as it can, and a one-line
// description of the change.
//
// Only a file every line of which pqcheck reads exactly the way OpenSSH
// does is edited: a NUL byte, a carriage return inside a line, or a line
// that is neither blank, a comment, nor a plain "[whitespace] keyword
// (whitespace or =) value" — keyword made of ASCII letters and digits
// alone — refuses the whole file. So do a line starting with "=", a
// quoted or partial keyword, a doubled "=" after the keyword, a keyword
// with no value, an ASCII control byte on any non-comment line, and a
// Host or Match line holding a quote, a backslash, an '=' (Match only)
// or a byte outside printable ASCII and TAB; OpenSSH reads all of
// those, and pqcheck's reading of the block they belong to could differ
// from the client's.
//
// The first KexAlgorithms value OpenSSH obtains wins. In this file a value
// applies to the default when it comes before any Host or Match line, or
// in a Host block whose patterns are all a bare "*". If such a line
// exists, its value is rewritten in place: the hybrids in front of its
// names, its "^" kept. Otherwise one line is added at the end: as a plain
// line when the file has no Host or Match line, inside a trailing
// "Host *" block, or in a new "Host *" block. A Host line that mixes "*"
// with any other pattern, negated or not, leaves some hosts out: a
// KexAlgorithms line inside such a block is refused, and a line added at
// the end goes into a new "Host *" block that covers the left-out hosts
// too. Named blocks that come
// earlier keep winning for their hosts. A Match block, an Include, or a
// line pqcheck cannot read may still set the default first; the client
// decides afterwards (Fixer.Apply), not this function.
func editConfig(old []byte, hybrids []string) ([]byte, string, error) {
	if len(old) == 0 {
		return newConfig(hybrids), "add a Host * block with " + kexLine(hybrids), nil
	}
	if err := checkConfigLines(old); err != nil {
		return nil, "", err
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
	mixedStar, mixedNeg := false, false
	indent := ""
	target := -1
	for i, l := range lines {
		kw, at, err := lineAllowlist(l.text)
		if err != nil {
			return nil, "", fmt.Errorf("%w: line %d %s", errEdit, i+1, err)
		}
		if kw == "" {
			continue
		}
		switch kw {
		case "host":
			sawBlock = true
			star, neg, other := false, false, false
			for _, p := range asciiFields(beforeComment(l.text[at:])) {
				switch {
				case p == "*":
					star = true
				case strings.HasPrefix(p, "!"):
					neg = true
				default:
					other = true
				}
			}
			switch {
			case star && !neg && !other:
				inDefault, lastIsStar, mixedStar, mixedNeg = true, true, false, false
			case star:
				inDefault, lastIsStar, mixedStar, mixedNeg = false, false, true, neg && !other
			default:
				inDefault, lastIsStar, mixedStar, mixedNeg = false, false, false, false
			}
			indent = ""
		case "match":
			sawBlock, inDefault, lastIsStar = true, false, false
			mixedStar, mixedNeg = false, false
			indent = ""
		case "kexalgorithms":
			if inDefault && target < 0 {
				target = i
			}
			if mixedStar && target < 0 {
				if mixedNeg {
					return nil, "", fmt.Errorf("%w: line %d sets KexAlgorithms in a negated Host * block, which excludes some hosts from the default", errEdit, i+1)
				}
				return nil, "", fmt.Errorf("%w: line %d sets KexAlgorithms in a Host block that mixes \"*\" with other patterns", errEdit, i+1)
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
		if rawKex := strings.Trim(beforeComment(value), " \t"); strings.ContainsAny(rawKex, " \t\"'\\") || rawKex == "" {
			return nil, "", fmt.Errorf("%w: line %d has a KexAlgorithms value pqcheck cannot read", errEdit, target+1)
		}
		end := strings.IndexAny(value, " \t")
		if end < 0 {
			end = len(value)
		}
		token, rest := value[:end], value[end:]
		caret := ""
		switch token[0] {
		case '+', '-':
			return nil, "", fmt.Errorf("%w: line %d (%s) adds to or removes from the default list; put %s above this line by hand (the first matching KexAlgorithms line wins)", errEdit, target+1, strings.TrimSpace(l.text), kexLine(hybrids))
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

// checkConfigLines applies the structural rules every config read for
// editing must pass: no NUL byte, no carriage return inside a line, the
// per-line allowlist (blank, comment, or keyword + value), no ASCII
// control bytes outside comments, printable ASCII and TAB only on Host
// and Match lines with no quote, backslash or '='. Both editConfig and
// the plan-time named-host check run it, so a file fix refuses to edit
// is also a file fix reports as unchecked.
func checkConfigLines(old []byte) error {
	body := bytes.TrimPrefix(old, []byte(utf8BOM))
	if bytes.IndexByte(body, 0) >= 0 {
		return fmt.Errorf("%w: the file holds a NUL byte", errEdit)
	}
	for i, l := range splitLines(body) {
		if strings.IndexByte(l.text, '\r') >= 0 {
			return fmt.Errorf("%w: line %d holds a carriage return", errEdit, i+1)
		}
		kw, at, err := lineAllowlist(l.text)
		if err != nil {
			return fmt.Errorf("%w: line %d %s", errEdit, i+1, err)
		}
		if kw == "" {
			continue
		}
		raw := beforeComment(l.text[at:])
		switch kw {
		case "host", "match":
			kind := "Host"
			if kw == "match" {
				kind = "Match"
			}
			for j := 0; j < len(l.text); j++ {
				if b := l.text[j]; (b < 0x20 && b != '\t') || b > 0x7e {
					return fmt.Errorf("%w: line %d holds a non-ASCII or control character on a %s line", errEdit, i+1, kind)
				}
			}
			if strings.ContainsAny(l.text, "\"'\\") {
				return fmt.Errorf("%w: line %d has a backslash or a quote on a %s line", errEdit, i+1, kind)
			}
			if kw == "host" {
				if strings.ContainsRune(raw, '=') {
					return fmt.Errorf("%w: line %d has '=' in a Host line", errEdit, i+1)
				}
			} else if strings.ContainsRune(l.text, '=') {
				// Any '=' on a Match line: OpenSSH 9.2p1 splits a
				// criterion at every '=' (Match !localuser=nosuch=host
				// app.example still applies), newer releases do not, so
				// no '='-bearing Match line is safe to edit around.
				return fmt.Errorf("%w: line %d has '=' on a Match line", errEdit, i+1)
			}
		default:
			for j := 0; j < len(l.text); j++ {
				if b := l.text[j]; (b < 0x20 && b != '\t') || b == 0x7f {
					return fmt.Errorf("%w: line %d holds a control character", errEdit, i+1)
				}
			}
		}
	}
	return nil
}

// asciiFields splits s on ASCII space and TAB only: real ssh_config
// treats other bytes (\v, \f, NBSP) as parts of the token, not
// separators, and Go's strings.Fields would split them.
func asciiFields(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '\t' })
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// literalHosts returns the host names a config gives in places a check
// can miss: patterns of Host lines, and the arguments of host and
// originalhost Match criteria, that hold no pattern character, in file
// order, each once. A name negated where it appears ("Host * !ad", or the
// argument "a,!b" or the criterion "!host") is also in negated: such a
// name can keep an order the default leaves behind.
func literalHosts(b []byte) (names []string, negated map[string]bool) {
	negated = map[string]bool{}
	add := func(p string, neg bool) {
		neg = neg || strings.HasPrefix(p, "!")
		p = strings.TrimPrefix(p, "!")
		if p == "" || strings.ContainsAny(p, "*?!\"'\\,=") || !validHost(p) {
			return
		}
		if neg {
			negated[p] = true
		}
		if !contains(names, p) {
			names = append(names, p)
		}
	}
	for _, l := range splitLines(bytes.TrimPrefix(b, []byte(utf8BOM))) {
		kw, at, ok := keyword(l.text)
		if !ok {
			continue
		}
		raw := beforeComment(l.text[at:])
		switch kw {
		case "host":
			for _, p := range asciiFields(raw) {
				add(p, strings.HasPrefix(p, "!"))
			}
		case "match":
			// A criterion's argument follows it in the next field
			// ("Match host app.example" names app.example). A Match line
			// holding '=' is refused for the whole file, so no '=' form
			// reaches here.
			crit := asciiFields(raw)
			for i := 0; i < len(crit); i++ {
				neg := strings.HasPrefix(crit[i], "!")
				c := strings.ToLower(strings.TrimPrefix(crit[i], "!"))
				switch c {
				case "host", "originalhost":
					if i+1 >= len(crit) {
						continue
					}
					i++
					for _, p := range strings.Split(crit[i], ",") {
						add(p, neg || strings.HasPrefix(p, "!"))
					}
				case "localuser", "version":
					i++
				}
			}
		}
	}
	return names, negated
}
