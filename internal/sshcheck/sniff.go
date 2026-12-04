package sshcheck

import (
	"encoding/binary"
	"net"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

// kexInit mirrors SSH_MSG_KEXINIT (RFC 4253 §7.1) for ssh.Unmarshal. The
// layout matches golang.org/x/crypto/ssh's unexported kexInitMsg.
type kexInit struct {
	Cookie                  [16]byte `sshtype:"20"`
	KexAlgos                []string
	ServerHostKeyAlgos      []string
	CiphersClientServer     []string
	CiphersServerClient     []string
	MACsClientServer        []string
	MACsServerClient        []string
	CompressionClientServer []string
	CompressionServerClient []string
	LanguagesClientServer   []string
	LanguagesServerClient   []string
	FirstKexFollows         bool
	Reserved                uint32
}

// kexInitReader collects the plaintext stream of one direction until its
// first SSH_MSG_KEXINIT, which is sent before any key is agreed, and
// decodes it. It reads; it never changes a byte.
type kexInitReader struct {
	mu      sync.Mutex
	buf     []byte
	version bool // the identification line has been passed
	done    bool
	kex     []string
	hostKey []string
}

const sniffLimit = 256 << 10

func (r *kexInitReader) feed(p []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.done {
		return
	}
	r.buf = append(r.buf, p...)
	if len(r.buf) > sniffLimit {
		r.done, r.buf = true, nil
		return
	}
	for !r.version {
		i := strings.IndexByte(string(r.buf), '\n')
		if i < 0 {
			return
		}
		line := string(r.buf[:i])
		r.buf = r.buf[i+1:]
		// Lines before "SSH-" are allowed from a server (RFC 4253 §4.2).
		r.version = strings.HasPrefix(line, "SSH-")
	}
	if len(r.buf) < 5 {
		return
	}
	n := int(binary.BigEndian.Uint32(r.buf))
	if n < 2 || n > sniffLimit {
		r.done, r.buf = true, nil
		return
	}
	if len(r.buf) < 4+n {
		return
	}
	pad := int(r.buf[4])
	r.done = true
	if 1+pad >= n {
		r.buf = nil
		return
	}
	payload := r.buf[5 : 4+n-pad]
	r.buf = nil
	var msg kexInit
	if err := ssh.Unmarshal(payload, &msg); err == nil {
		r.kex, r.hostKey = msg.KexAlgos, msg.ServerHostKeyAlgos
	}
}

func (r *kexInitReader) list() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.kex
}

// hostKeyList returns the host key algorithms of the first KEXINIT.
func (r *kexInitReader) hostKeyList() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.hostKey
}

// sniffConn passes every byte through and keeps a copy of both first
// KEXINIT messages.
type sniffConn struct {
	net.Conn
	sent, received kexInitReader
}

func (c *sniffConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.received.feed(p[:n])
	return n, err
}

func (c *sniffConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.sent.feed(p[:n])
	return n, err
}

// negotiated applies the RFC 4253 §7.1 rule to the two lists sent on the
// wire: the first client algorithm the server also lists.
func negotiated(client, server []string) string {
	for _, c := range client {
		for _, s := range server {
			if c == s {
				return c
			}
		}
	}
	return ""
}
