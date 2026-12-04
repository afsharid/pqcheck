package sshcheck

import "testing"

// Y7 of round Y. Only on Windows does ssh end its lines with CRLF. Elsewhere
// a config file name may end in a CR, and ssh -v logs it as it is: pqcheck
// must look up that name, not the one without the CR (as rawValue does for
// ssh -G values since round X).
func TestParseReadReportCR(t *testing.T) {
	log := fakeRelease + readPrefix + "/dir/cfg\r\n"
	for _, tc := range []struct{ goos, want string }{
		{"linux", "/dir/cfg\r"},
		{"darwin", "/dir/cfg\r"},
		{"windows", "/dir/cfg"},
	} {
		old := scanGOOS
		scanGOOS = tc.goos
		r := parseReadReport(log)
		scanGOOS = old
		if !r.understood || len(r.files) != 1 || r.files[0] != tc.want {
			t.Errorf("%s: understood %v, files %q; want [%q]", tc.goos, r.understood, r.files, tc.want)
		}
	}
}
