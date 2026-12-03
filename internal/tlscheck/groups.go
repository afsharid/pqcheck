// Package tlscheck runs one TLS handshake with one server and reports the
// key exchange group it negotiated.
package tlscheck

import (
	"crypto/tls"
	"fmt"
)

// Kind classifies a TLS key exchange group.
type Kind int

const (
	// Unlisted groups are not in tlsGroupTable.
	Unlisted Kind = iota
	// Classical groups resist no quantum attacker.
	Classical
	// Hybrid groups combine an ECDH group with ML-KEM (RFC 10024).
	Hybrid
)

func (k Kind) String() string {
	switch k {
	case Classical:
		return "classical"
	case Hybrid:
		return "hybrid"
	}
	return "unlisted"
}

// group is one row of tlsGroupTable.
type group struct {
	ID     tls.CurveID
	Name   string // IANA "TLS Supported Groups" name
	Kind   Kind
	Source string // section of docs/FACTS.md
}

// tlsGroupTable lists every group pqcheck offers. Values and names follow
// the IANA "TLS Supported Groups" registry; see docs/FACTS.md, "TLS
// supported groups". Pure ML-KEM groups are absent: pqcheck recommends
// hybrids only, and a server that picks one is reported as unknown.
var tlsGroupTable = []group{
	{tls.X25519MLKEM768, "X25519MLKEM768", Hybrid, "FACTS: TLS supported groups (IANA 4588, RFC 10024)"},
	{tls.SecP256r1MLKEM768, "SecP256r1MLKEM768", Hybrid, "FACTS: TLS supported groups (IANA 4587, RFC 10024)"},
	{tls.SecP384r1MLKEM1024, "SecP384r1MLKEM1024", Hybrid, "FACTS: TLS supported groups (IANA 4589, RFC 10024)"},
	{tls.X25519, "x25519", Classical, "FACTS: TLS supported groups (IANA 29)"},
	{tls.CurveP256, "secp256r1", Classical, "FACTS: TLS supported groups (IANA 23)"},
	{tls.CurveP384, "secp384r1", Classical, "FACTS: TLS supported groups (IANA 24)"},
	{tls.CurveP521, "secp521r1", Classical, "FACTS: TLS supported groups (IANA 25)"},
}

// offered returns the groups pqcheck puts in Config.CurvePreferences.
func offered() []tls.CurveID {
	ids := make([]tls.CurveID, len(tlsGroupTable))
	for i, g := range tlsGroupTable {
		ids[i] = g.ID
	}
	return ids
}

// lookup returns the table row for id and whether there is one.
func lookup(id tls.CurveID) (group, bool) {
	for _, g := range tlsGroupTable {
		if g.ID == id {
			return g, true
		}
	}
	return group{}, false
}

// KindOf classifies id by tlsGroupTable.
func KindOf(id tls.CurveID) Kind {
	g, _ := lookup(id)
	return g.Kind
}

// groupName gives the IANA name and code point, for example
// "X25519MLKEM768 (0x11EC)".
func groupName(id tls.CurveID) string {
	if g, ok := lookup(id); ok {
		return fmt.Sprintf("%s (0x%04X)", g.Name, uint16(id))
	}
	return fmt.Sprintf("group 0x%04X", uint16(id))
}
