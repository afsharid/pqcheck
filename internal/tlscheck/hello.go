package tlscheck

import (
	"crypto/tls"
	"net"
	"sync"

	"golang.org/x/crypto/cryptobyte"
)

// TLS wire constants (RFC 8446 §4, §5.1).
const (
	recordHandshake    = 22
	typeClientHello    = 1
	extSupportedGroups = 10
	extSupportedVers   = 43
	maxHelloBytes      = 1 << 17
)

// hello is what pqcheck's own first ClientHello offered, read from the bytes
// it wrote. It is observed rather than assumed, because GODEBUG settings or
// FIPS mode can remove groups from what Config.CurvePreferences asks for.
type hello struct {
	groups   []tls.CurveID
	versions []uint16
}

func (h *hello) offersGroup(id tls.CurveID) bool {
	for _, g := range h.groups {
		if g == id {
			return true
		}
	}
	return false
}

func (h *hello) offersVersion(v uint16) bool {
	for _, x := range h.versions {
		if x == v {
			return true
		}
	}
	return false
}

// helloConn records the client's outgoing bytes until its first ClientHello
// is complete. It never changes a byte.
type helloConn struct {
	net.Conn
	mu     sync.Mutex
	rec    []byte // raw outgoing bytes not yet split into records
	hs     []byte // handshake bytes from the records so far
	done   bool
	parsed *hello
}

func (c *helloConn) Write(p []byte) (int, error) {
	c.observe(p)
	return c.Conn.Write(p)
}

func (c *helloConn) observe(p []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return
	}
	c.rec = append(c.rec, p...)
	for len(c.rec) >= 5 {
		n := int(c.rec[3])<<8 | int(c.rec[4])
		if len(c.rec) < 5+n {
			return
		}
		if c.rec[0] != recordHandshake {
			c.done = true
			return
		}
		c.hs = append(c.hs, c.rec[5:5+n]...)
		c.rec = c.rec[5+n:]
		if len(c.hs) >= 4 {
			m := int(c.hs[1])<<16 | int(c.hs[2])<<8 | int(c.hs[3])
			if c.hs[0] != typeClientHello || m > maxHelloBytes {
				c.done = true
				return
			}
			if len(c.hs) >= 4+m {
				c.parsed = parseClientHello(c.hs[4 : 4+m])
				c.done = true
				return
			}
		}
	}
}

// hello returns the parsed ClientHello, or nil.
func (c *helloConn) hello() *hello {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.parsed
}

// parseClientHello reads the supported_groups and supported_versions
// extensions of a ClientHello body (RFC 8446 §4.1.2). It returns nil when
// the body does not parse.
func parseClientHello(body []byte) *hello {
	s := cryptobyte.String(body)
	var legacyVersion uint16
	var random, sessionID, suites, compression, exts cryptobyte.String
	if !s.ReadUint16(&legacyVersion) || !s.ReadBytes((*[]byte)(&random), 32) ||
		!s.ReadUint8LengthPrefixed(&sessionID) || !s.ReadUint16LengthPrefixed(&suites) ||
		!s.ReadUint8LengthPrefixed(&compression) || !s.ReadUint16LengthPrefixed(&exts) || !s.Empty() {
		return nil
	}
	h := &hello{}
	for !exts.Empty() {
		var typ uint16
		var data cryptobyte.String
		if !exts.ReadUint16(&typ) || !exts.ReadUint16LengthPrefixed(&data) {
			return nil
		}
		switch typ {
		case extSupportedGroups:
			var list cryptobyte.String
			if !data.ReadUint16LengthPrefixed(&list) || !data.Empty() {
				return nil
			}
			for !list.Empty() {
				var g uint16
				if !list.ReadUint16(&g) {
					return nil
				}
				h.groups = append(h.groups, tls.CurveID(g))
			}
		case extSupportedVers:
			var list cryptobyte.String
			if !data.ReadUint8LengthPrefixed(&list) || !data.Empty() {
				return nil
			}
			for !list.Empty() {
				var v uint16
				if !list.ReadUint16(&v) {
					return nil
				}
				h.versions = append(h.versions, v)
			}
		}
	}
	if len(h.versions) == 0 {
		h.versions = []uint16{legacyVersion}
	}
	return h
}
