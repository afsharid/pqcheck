// Package browsercheck finds installed web browsers and reads their
// versions without starting them, opening a connection or writing a file.
//
// A version number is not an observation of a handshake, so no finding from
// this package is ever protected or capable: below the sourced threshold a browser is
// unprotected, at or above it unknown.
package browsercheck

// ObserveURL is a page that shows the key exchange a browser negotiated.
// Source: docs/FACTS.md, "Public TLS test servers".
const ObserveURL = "https://pq.cloudflareresearch.com/"

// browser is one row of browserTable. Threshold is the first major version
// that offers X25519MLKEM768 by default; zero means pqcheck has no sourced
// mapping for this browser.
type browser struct {
	Key       string // finding ID suffix
	Name      string
	Threshold int
	// HTTP3 is the first major version that also offers it over HTTP/3,
	// when that differs from Threshold.
	HTTP3 int
	// Draft is the version range that offered only the withdrawn
	// X25519Kyber768Draft00 (0x6399) by default.
	Draft  [2]int
	Source string // section of docs/FACTS.md
}

// browserTable maps browser versions to default hybrid support. Each row
// cites docs/FACTS.md, "Browser defaults".
var browserTable = []browser{
	{Key: "chrome", Name: "Google Chrome", Threshold: 131, Draft: [2]int{124, 130},
		Source: "FACTS: Browser defaults, Chrome (Chromium policy PostQuantumKeyAgreementEnabled; Chrome Platform Status 5257822742249472)"},
	{Key: "edge", Name: "Microsoft Edge", Threshold: 131,
		Source: "FACTS: Browser defaults, Edge (Edge stable release notes 131.0.2903.48)"},
	{Key: "firefox", Name: "Mozilla Firefox", Threshold: 132, HTTP3: 135,
		Source: "FACTS: Browser defaults, Firefox (release notes 132.0 and 135.0; StaticPrefList.yaml at FIREFOX_132_0_RELEASE)"},
	{Key: "brave", Name: "Brave"},
	{Key: "chromium", Name: "Chromium"},
	{Key: "opera", Name: "Opera"},
	{Key: "vivaldi", Name: "Vivaldi"},
}

// safariMacOS is the first macOS major version whose system TLS, which
// Safari uses, offers X25519MLKEM768 by default. Source: docs/FACTS.md,
// "Browser defaults, Safari" (Apple 122756).
const (
	safariMacOS  = 26
	safariSource = "FACTS: Browser defaults, Safari (Apple support article 122756)"
)

func byKey(k string) browser {
	for _, b := range browserTable {
		if b.Key == k {
			return b
		}
	}
	panic("browsercheck: no table row " + k)
}
