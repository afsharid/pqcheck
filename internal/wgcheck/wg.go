// Package wgcheck reports whether every WireGuard peer on this computer
// mixes a preshared key into its handshake. It runs only `wg show`, whose
// keys the runner hides (WG_HIDE_KEYS=always), and keeps no key, address
// or endpoint from its output.
package wgcheck

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/guide"
	"github.com/afsharid/pqcheck/internal/machine"
)

// ID and Title of the finding this package returns.
const (
	ID    = "vpn.wireguard"
	Title = "WireGuard preshared keys"
)

const guideName = "wireguard"

// hidden is what `wg show` prints for a key when WG_HIDE_KEYS is not
// "never" (show.c masked_key; docs/FACTS.md, "WireGuard").
const hidden = "(hidden)"

// lineKinds is the table of `wg show` lines pqcheck reads, from show.c
// pretty_print (docs/FACTS.md, "WireGuard"). Every other line is skipped
// without being kept.
const (
	interfaceLine = "interface: "
	peerLine      = "peer: "
	privateLine   = "  private key: "
	presharedLine = "  preshared key: "
)

var errRefused = errors.New("wgcheck: command not on the read-only list")

// run allows exactly `<wg> show`. preshared-keys, dump, showconf and every
// other form are refused.
func run(ctx context.Context, s machine.System, bin string, args ...string) ([]byte, error) {
	base := strings.ToLower(bin[strings.LastIndexAny(bin, `/\`)+1:])
	if base != "wg" && base != "wg.exe" {
		return nil, errRefused
	}
	if len(args) != 1 || args[0] != "show" {
		return nil, errRefused
	}
	return s.Run(ctx, bin, args...)
}

const limits = "pqcheck runs `wg show` and reads only interface names and whether each peer has a preshared key; " +
	"a preshared key protects a tunnel only if it was shared out of band and is kept secret, " +
	"interfaces wg cannot read and tunnels managed by apps that do not use wg are not seen."

// nameRe is a Linux interface name; any other name is shown as "?".
var nameRe = regexp.MustCompile(`^[A-Za-z0-9_.=+-]{1,15}$`)

// iface is what pqcheck keeps of one interface: its name and peer counts.
type iface struct {
	name           string
	peers, withPSK int
}

// parse reads the output of `wg show`. It keeps no key and no address.
func parse(out []byte) ([]iface, error) {
	if strings.ContainsRune(string(out), '\x1b') {
		return nil, errors.New("the output has terminal escape codes")
	}
	var ifs []iface
	// state is where the last line was: in an interface header, in a
	// peer without a preshared key line yet, or in a peer that had one.
	const (
		header = iota
		peer
		peerPSK
	)
	state := header
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, "\r")
		switch {
		case strings.HasPrefix(line, interfaceLine):
			name := strings.TrimPrefix(line, interfaceLine)
			if !nameRe.MatchString(name) {
				name = "?"
			}
			ifs = append(ifs, iface{name: name})
			state = header
		case len(ifs) == 0 && line != "":
			return nil, errors.New("a line comes before the first interface")
		case strings.HasPrefix(line, peerLine):
			ifs[len(ifs)-1].peers++
			state = peer
		case strings.HasPrefix(line, privateLine):
			if state != header || strings.TrimPrefix(line, privateLine) != hidden {
				return nil, errors.New("a private key line is not " + hidden)
			}
		case strings.HasPrefix(line, presharedLine):
			if state != peer || strings.TrimPrefix(line, presharedLine) != hidden {
				return nil, errors.New("a preshared key line is out of place or not " + hidden)
			}
			ifs[len(ifs)-1].withPSK++
			state = peerPSK
		case strings.HasPrefix(line, "  "), line == "":
		default:
			return nil, errors.New("a line was not understood")
		}
	}
	return ifs, nil
}

// Audit returns one finding.
func Audit(ctx context.Context, s machine.System) []finding.Finding {
	f := finding.Finding{ID: ID, Title: Title, Status: finding.Unknown}
	unknown := func(why string) []finding.Finding {
		f.Detail = why + ". " + limits
		f.Fix = guide.Fix("check your WireGuard tunnels by hand", guideName)
		return []finding.Finding{f}
	}
	bins := machine.Executables(s, "wg", 1)
	if len(bins) == 0 {
		return unknown("no wg executable on PATH")
	}
	f.Client = bins[0]
	out, err := run(ctx, s, bins[0], "show")
	if err != nil {
		return unknown("`wg show` exited with an error; reading an interface needs administrator rights")
	}
	ifs, err := parse(out)
	switch {
	case err != nil:
		return unknown("the output of `wg show` was not understood: " + err.Error())
	case len(ifs) == 0:
		return unknown("no WireGuard interface is up")
	}
	var parts []string
	peers, withPSK := 0, 0
	for _, i := range ifs {
		parts = append(parts, fmt.Sprintf("%s: %d of %d peers with a preshared key", i.name, i.withPSK, i.peers))
		peers += i.peers
		withPSK += i.withPSK
	}
	ev := strings.Join(parts, "; ")
	switch {
	case withPSK < peers:
		f.Status, f.Evidence = finding.Unprotected, ev
		f.Fix = guide.Fix("add a preshared key to every peer, on both ends", guideName)
	case peers > 0:
		f.Status, f.Evidence = finding.Protected, ev
	default:
		return unknown(ev)
	}
	f.Detail = limits
	return []finding.Finding{f}
}
