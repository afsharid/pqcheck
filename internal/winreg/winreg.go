// Package winreg reads string values from the Windows registry with the
// syscall package only. On other systems every read fails.
package winreg

import "strings"

// expand replaces each %NAME% in s with getenv(NAME), the way Windows
// expands a REG_EXPAND_SZ value. A name getenv does not know, and a lone
// %, stay as they are.
func expand(s string, getenv func(string) string) string {
	var b strings.Builder
	for {
		i := strings.IndexByte(s, '%')
		if i < 0 {
			break
		}
		j := strings.IndexByte(s[i+1:], '%')
		if j < 0 {
			break
		}
		name := s[i+1 : i+1+j]
		if v := getenv(name); name != "" && v != "" {
			b.WriteString(s[:i])
			b.WriteString(v)
			s = s[i+2+j:]
			continue
		}
		b.WriteString(s[:i+1+j])
		s = s[i+1+j:]
	}
	b.WriteString(s)
	return b.String()
}
