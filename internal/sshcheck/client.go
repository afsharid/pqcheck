package sshcheck

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// Client is what the local OpenSSH client reports about itself and its
// effective configuration for one host. It is read with `ssh -V` and
// `ssh -G`; neither opens a network connection.
type Client struct {
	Version  string   // first line of `ssh -V`, empty if unknown
	Hostname string   // `ssh -G` hostname
	Port     string   // `ssh -G` port
	Kex      []string // `ssh -G` kexalgorithms, in order
	HostKeys []string // `ssh -G` hostkeyalgorithms, in order
	Proxy    string   // proxyjump or proxycommand, if set
}

// errNoSSH reports that no ssh executable was found on PATH.
var errNoSSH = errors.New("no ssh executable on PATH")

// runSSH runs the ssh executable directly, without a shell. Tests replace it.
var runSSH = func(ctx context.Context, args ...string) (stdout, stderr []byte, err error) {
	path, err := exec.LookPath("ssh")
	if err != nil {
		return nil, nil, errNoSSH
	}
	var o, e bytes.Buffer
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stdout, cmd.Stderr = &o, &e
	err = cmd.Run()
	return o.Bytes(), e.Bytes(), err
}

// Version returns the first line of `ssh -V`, which OpenSSH prints on stderr.
func Version(ctx context.Context) (string, error) {
	o, e, err := runSSH(ctx, "-V")
	if err != nil {
		return "", fmt.Errorf("ssh -V: %w", err)
	}
	for _, out := range [][]byte{e, o} {
		if line := firstLine(string(out)); line != "" {
			return line, nil
		}
	}
	return "", errors.New("ssh -V printed nothing")
}

// Resolve returns the client's effective configuration for host.
func Resolve(ctx context.Context, host string) (Client, error) {
	if host == "" || strings.HasPrefix(host, "-") {
		return Client{}, fmt.Errorf("invalid host %q", host)
	}
	o, _, err := runSSH(ctx, "-G", host)
	if err != nil {
		return Client{}, fmt.Errorf("ssh -G: %w", err)
	}
	c := ParseG(string(o))
	if len(c.Kex) == 0 {
		return c, errors.New("no kexalgorithms line in `ssh -G` output")
	}
	return c, nil
}

// ParseG parses `ssh -G` output. It accepts LF and CRLF line endings.
func ParseG(out string) Client {
	var c Client
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		key, value = strings.ToLower(key), strings.TrimSpace(value)
		if seen[key] {
			continue
		}
		seen[key] = true
		switch key {
		case "hostname":
			c.Hostname = value
		case "port":
			c.Port = value
		case "kexalgorithms":
			c.Kex = splitList(value)
		case "hostkeyalgorithms":
			c.HostKeys = splitList(value)
		case "proxyjump", "proxycommand":
			if value != "" && !strings.EqualFold(value, "none") && c.Proxy == "" {
				c.Proxy = key + " " + value
			}
		}
	}
	return c
}

func splitList(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return strings.TrimSpace(line)
}
