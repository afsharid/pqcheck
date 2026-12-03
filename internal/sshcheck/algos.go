package sshcheck

// Kind says whether an SSH key exchange combines a classical exchange with a
// post-quantum KEM.
type Kind int

const (
	// Unlisted names are absent from the table; no verdict rests on them.
	Unlisted Kind = iota
	Classical
	Hybrid
)

// kexTable is the one SSH key exchange table. audit and verify both read it.
// Each entry cites docs/FACTS.md; change an algorithm here and nowhere else.
var kexTable = map[string]Kind{
	// FACTS: "SSH key exchange names" (IANA registry, RFC 9941, RFC 10042).
	"mlkem768x25519-sha256":              Hybrid,
	"mlkem768nistp256-sha256":            Hybrid,
	"sntrup761x25519-sha512":             Hybrid,
	"sntrup761x25519-sha512@openssh.com": Hybrid,
	"mlkem1024nistp384-sha384":           Hybrid,

	// FACTS: "SSH key exchange names", classical entries.
	"curve25519-sha256":                    Classical,
	"curve25519-sha256@libssh.org":         Classical,
	"ecdh-sha2-nistp256":                   Classical,
	"ecdh-sha2-nistp384":                   Classical,
	"ecdh-sha2-nistp521":                   Classical,
	"diffie-hellman-group1-sha1":           Classical,
	"diffie-hellman-group14-sha1":          Classical,
	"diffie-hellman-group14-sha256":        Classical,
	"diffie-hellman-group16-sha512":        Classical,
	"diffie-hellman-group18-sha512":        Classical,
	"diffie-hellman-group-exchange-sha1":   Classical,
	"diffie-hellman-group-exchange-sha256": Classical,
}

// KindOf returns the table entry for a key exchange name.
func KindOf(name string) Kind { return kexTable[name] }
