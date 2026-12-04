// Package wgcheck reports whether every WireGuard peer on this computer
// mixes a preshared key into its handshake. It runs only `wg show`, whose
// keys the runner hides (WG_HIDE_KEYS=always), and `wg show interfaces`,
// and keeps no key, address or endpoint from their output.
package wgcheck

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/afsharid/pqcheck/internal/finding"
	"github.com/afsharid/pqcheck/internal/guide"
	"github.com/afsharid/pqcheck/internal/machine"
	"github.com/afsharid/pqcheck/internal/regfile"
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

// allowed are the only argument lists pqcheck passes to wg.
var allowed = [][]string{{"show"}, {"show", "interfaces"}}

// run allows exactly `<wg> show` and `<wg> show interfaces`.
// preshared-keys, dump, showconf and every other form are refused.
func run(ctx context.Context, s machine.System, bin string, args ...string) ([]byte, error) {
	base := strings.ToLower(bin[strings.LastIndexAny(bin, `/\`)+1:])
	if base != "wg" && base != "wg.exe" {
		return nil, errRefused
	}
	for _, a := range allowed {
		if strings.Join(a, "\x00") == strings.Join(args, "\x00") {
			return s.Run(ctx, bin, args...)
		}
	}
	return nil, errRefused
}

// sockDirs are where wireguard-tools looks for userspace interfaces'
// sockets (RUNSTATEDIR "/wireguard/", ipc-uapi-unix.h; docs/FACTS.md,
// "WireGuard"). wg deletes a socket there whose process is gone, so pqcheck
// does not run wg when it may write to one of them.
var sockDirs = []string{"/var/run/wireguard", "/run/wireguard"}

// writable reports whether this process may write to the directory dir;
// set per platform (wg_unix.go, wg_windows.go).
var writable func(dir string) bool

const limits = "pqcheck runs `wg show` and `wg show interfaces` and reads only interface names and whether each peer has a preshared key; " +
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

// sameNames reports whether list, the output of `wg show interfaces`, has
// exactly the interface names of ifs, each a valid name (nameRe).
func sameNames(ifs []iface, list string) bool {
	listed := strings.Fields(list)
	if len(listed) != len(ifs) {
		return false
	}
	shown := make([]string, len(ifs))
	for i, x := range ifs {
		shown[i] = x.name
	}
	sort.Strings(listed)
	sort.Strings(shown)
	for i := range listed {
		if !nameRe.MatchString(listed[i]) || listed[i] != shown[i] {
			return false
		}
	}
	return true
}

// linuxDirs are directories whose presence shows WireGuard on Linux:
// wg-quick's configuration directory and the userspace socket directories
// (sockDirs). Each is stat'ed, never listed or read (docs/FACTS.md,
// "Absent items").
var linuxDirs = append([]string{"/etc/wireguard"}, sockDirs...)

// netDir lists the network interfaces; the uevent file of a kernel
// WireGuard interface has the line devType (drivers/net/wireguard/device.c;
// docs/FACTS.md, "Absent items").
const (
	netDir  = "/sys/class/net"
	devType = "DEVTYPE=wireguard"
)

// absent reports a positive observation that WireGuard is not installed: no
// PATH entry has a wg at all, and the app that ships no wg on PATH is not
// there either (WireGuard.app on macOS; the WireGuard folder under
// %ProgramFiles% on Windows, which must then be an absolute path). On
// Linux linuxDirs are Missing, netDir lists without error and no
// interface's uevent has devType. Any error other than "does not exist"
// is no observation, and so is any other system.
func absent(s machine.System) bool {
	if !machine.AbsentOnPath(s, "wg") {
		return false
	}
	switch s.GOOS {
	case "darwin":
		return machine.Missing(s.Path("/Applications/WireGuard.app"))
	case "windows":
		pf := s.Getenv("ProgramFiles")
		return machine.IsAbs(s, pf) && machine.Missing(s.Path(pf, "WireGuard"))
	case "linux":
		return noLinuxWG(s)
	}
	// pqcheck knows no install places on other systems, so no PATH
	// without wg there is an observation that WireGuard is not installed.
	return false
}

func noLinuxWG(s machine.System) bool {
	for _, d := range linuxDirs {
		if !machine.Missing(s.Path(d)) {
			return false
		}
	}
	ents, err := os.ReadDir(s.Path(netDir))
	if err != nil {
		return false
	}
	for _, e := range ents {
		data, err := regfile.ReadFile(s.Path(netDir, e.Name(), "uevent"), 1<<12)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return false
		}
		for _, line := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(line) == devType {
				return false
			}
		}
	}
	return true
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
		f.Absent = absent(s)
		return unknown("no wg executable on PATH")
	}
	f.Client = bins[0]
	if s.GOOS != "windows" {
		for _, d := range sockDirs {
			if writable(s.Path(d)) {
				return unknown("this account can write to " + d + ", where wg deletes the socket of a stopped userspace interface, " +
					"and audit writes no file, so wg was not run; run audit as a user who cannot write there")
			}
		}
	}
	out, err := run(ctx, s, bins[0], "show")
	if err != nil {
		return unknown("`wg show` exited with an error; reading an interface needs administrator rights")
	}
	ifs, err := parse(out)
	if err != nil {
		return unknown("the output of `wg show` was not understood: " + err.Error())
	}
	// `wg show` skips, with exit 0, an interface it cannot read when it
	// read another one; `wg show interfaces` lists every name.
	names, err := run(ctx, s, bins[0], "show", "interfaces")
	if err != nil || !sameNames(ifs, string(names)) {
		return unknown("wg did not show every interface (`wg show` and `wg show interfaces` differ, or one failed); reading an interface needs administrator rights")
	}
	if len(ifs) == 0 {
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
