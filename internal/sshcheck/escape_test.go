package sshcheck

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/report"
)

// sshPacket frames payload as an unencrypted SSH binary packet (RFC 4253
// section 6): at least 4 bytes of padding, total a multiple of 8.
func sshPacket(payload []byte) []byte {
	pad := 8 - (5+len(payload))%8
	if pad < 4 {
		pad += 8
	}
	b := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+pad))
	b = append(b, byte(pad))
	b = append(b, payload...)
	return append(b, make([]byte, pad)...)
}

func sshString(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

// kexInitPayload is a server KEXINIT (RFC 4253 section 7.1) listing kex.
func kexInitPayload(kex string) []byte {
	b := append([]byte{20}, make([]byte, 16)...)
	for _, l := range []string{kex, "ssh-ed25519", "aes128-ctr", "aes128-ctr",
		"hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""} {
		b = sshString(b, l)
	}
	return append(b, 0, 0, 0, 0, 0)
}

// disconnect is a DISCONNECT (RFC 4253 section 11.1) with text msg.
func disconnect(msg string) []byte {
	b := binary.BigEndian.AppendUint32([]byte{1}, 2)
	b = sshString(b, msg)
	return sshString(b, "")
}

// rawSSHServer sends its banner, reads the client's, then writes packet
// and keeps the connection open until the client closes it.
func rawSSHServer(t *testing.T, packet []byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte("SSH-2.0-fake\r\n")); err != nil {
			return
		}
		if _, err := bufio.NewReader(c).ReadString('\n'); err != nil {
			return
		}
		if _, err := c.Write(sshPacket(packet)); err != nil {
			return
		}
		_, _ = c.Read(make([]byte, 1<<16))
	}()
	return ln.Addr().String()
}

// Server bytes (a KEXINIT name list, DISCONNECT text) reach the detail
// line; the text output shows control and bidirectional characters as
// visible escapes.
func TestVerifySSHTextEscapesServerBytes(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		packet     []byte
	}{
		{"kexinit", `evil\x1b[2J\u202e-kex`, kexInitPayload("evil\x1b[2J\u202e-kex,diffie-hellman-group14-sha256")},
		{"disconnect", `bye\x1b[31m`, disconnect("bye\x1b[31m\u202e")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := rawSSHServer(t, tc.packet)
			host, port, _ := net.SplitHostPort(addr)
			c := Client{Hostname: host, Port: port, Kex: []string{hybrid}, UserKnownHosts: []string{knownHostsFile(t)}}
			var log bytes.Buffer
			f := Verifier{Log: &log, Timeout: 5 * time.Second}.VerifyClient(context.Background(), "test-host", c)
			if f.Status != finding.Unknown || !strings.Contains(f.Detail, "evil") && !strings.Contains(f.Detail, "bye") {
				t.Fatalf("got %+v; want unknown naming what the server sent", f)
			}
			var b bytes.Buffer
			if err := report.Render(&b, []finding.Finding{f}, report.Text); err != nil {
				t.Fatal(err)
			}
			out := b.String()
			if strings.ContainsAny(out, "\x1b\u202e") || !strings.Contains(out, tc.want) {
				t.Errorf("text output %q: want no raw ESC or U+202E and %q", out, tc.want)
			}
		})
	}
}
