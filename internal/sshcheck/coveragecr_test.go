package sshcheck

import "testing"

// Y7 of round Y. ssh ends every line it logs on stderr with "\r\n", on
// every system (OpenSSH 9.2p1, 10.0p2 and macOS 10.5p1; docs/FACTS.md "A CR
// at the end of a config file name"). Outside Windows a config file name
// may end in a CR, and ssh -v logs it before its own CR: pqcheck must look
// up that name, not the one without the CR. Only the CR ssh adds goes.
func TestParseReadReportCR(t *testing.T) {
	for _, tc := range []struct {
		goos, line, want string
	}{
		{"linux", "/dir/cfg\r\r\n", "/dir/cfg\r"},
		{"darwin", "/dir/cfg\r\r\n", "/dir/cfg\r"},
		{"linux", "/dir/cfg\r\n", "/dir/cfg"},
		{"darwin", "/dir/cfg\r\n", "/dir/cfg"},
		{"linux", "/dir/cfg\n", "/dir/cfg"},
		// A Windows file name holds no CR.
		{"windows", "/dir/cfg\r\r\n", "/dir/cfg"},
		{"windows", "/dir/cfg\r\n", "/dir/cfg"},
		{"windows", "/dir/cfg\n", "/dir/cfg"},
	} {
		old := scanGOOS
		scanGOOS = tc.goos
		r := parseReadReport(fakeRelease + readPrefix + tc.line)
		scanGOOS = old
		if !r.understood || len(r.files) != 1 || r.files[0] != tc.want {
			t.Errorf("%s %q: understood %v, files %q; want [%q]", tc.goos, tc.line, r.understood, r.files, tc.want)
		}
	}
}
