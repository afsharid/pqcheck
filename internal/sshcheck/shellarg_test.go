package sshcheck

import (
	"testing"
)

// R3 of the review-1 audit: on Windows the hint's --ssh path is checked
// against an allow-list. Bare: ASCII letters and digits and _ . / : \ -.
// In double quotes also the space, + = , @ ( ) and letters and digits
// outside ASCII. Anything else, or a path that ends in a backslash, is
// not printed.

// shellArgCases are paths and the argument the hint shows for them on
// Windows; "" means the hint names the path instead of printing it.
var shellArgCases = []struct{ path, want string }{
	{`C:\OpenSSH\ssh.exe`, `C:\OpenSSH\ssh.exe`},
	{`C:/Program-Files/a_b.c/ssh.exe`, `C:/Program-Files/a_b.c/ssh.exe`},
	{`C:\Program Files\Git\usr\bin\ssh.exe`, `"C:\Program Files\Git\usr\bin\ssh.exe"`},
	{`C:\Program Files (x86)\ssh.exe`, `"C:\Program Files (x86)\ssh.exe"`},
	{`C:\a,b\ssh.exe`, `"C:\a,b\ssh.exe"`},
	{`C:\a@b\ssh.exe`, `"C:\a@b\ssh.exe"`},
	{`C:\a+b=c\ssh.exe`, `"C:\a+b=c\ssh.exe"`},
	{`C:\Users\Çağrı Işık\ssh.exe`, `"C:\Users\Çağrı Işık\ssh.exe"`},
	{`C:\Users\Øyvind\ssh.exe`, `"C:\Users\Øyvind\ssh.exe"`},
	// PowerShell reads U+201C, U+201D and U+201E as double quotes.
	{"C:\\x\u201d ; calc ; \u201c\\ssh.exe", ""},
	{"C:\\x\u201e ; calc\\ssh.exe", ""},
	// \" before the closing quote is an escaped quote.
	{`C:\a b\`, ""},
	{`C:\ab\`, ""},
	{`C:\it's\ssh.exe`, ""},
	{"C:\\a\u2014b\\ssh.exe", ""}, // em dash
	{"C:\\a\u2013b\\ssh.exe", ""}, // en dash
	{`C:\a&b\ssh.exe`, ""},
	{`C:\a;b\ssh.exe`, ""},
	{`C:\a^b\ssh.exe`, ""},
	{`C:\a!b\ssh.exe`, ""},
	{`C:\a$b\ssh.exe`, ""},
	{`C:\100%\ssh.exe`, ""},
	{"C:\\a`b\\ssh.exe", ""},
	{`C:\a"b\ssh.exe`, ""},
	{`C:\a[b]\ssh.exe`, ""},
	{`C:\a{b}\ssh.exe`, ""},
	{`C:\a#b\ssh.exe`, ""},
	{`C:\a~b\ssh.exe`, ""},
	{"C:\\a\x1b[31m\\ssh.exe", ""},
	{"C:\\a\u202eb\\ssh.exe", ""},
	{"C:\\a\u00a0b\\ssh.exe", ""}, // no-break space
	{"", ""},
}

func TestShellArgWindowsAllowList(t *testing.T) {
	for _, c := range shellArgCases {
		got, ok := shellArg(c.path, "windows")
		if c.want == "" {
			if ok {
				t.Errorf("%q: printed as %s, want it not printed", c.path, got)
			}
			continue
		}
		if !ok || got != c.want {
			t.Errorf("%q: %q (ok %v), want %q", c.path, got, ok, c.want)
		}
	}
}
