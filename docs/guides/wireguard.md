# WireGuard preshared keys (`vpn.wireguard`)

## What the finding means

WireGuard's handshake uses Curve25519, which a quantum computer could
break: traffic recorded today could be decrypted later. A preshared key
(PSK) on a peer mixes a secret symmetric key into that handshake, which
WireGuard documents as its option for post-quantum resistance. Without a
PSK, the tunnel to that peer relies on Curve25519 alone.

pqcheck runs the first `wg` on PATH as `wg show`, with `WG_HIDE_KEYS=always`
so that `wg` prints every private and preshared key as `(hidden)`, and
then as `wg show interfaces`, which lists every interface name. It keeps
only the interface names and, for each interface, how many peers there
are and how many have a `preshared key` line. Public keys, addresses and
endpoints are not kept.

- `unprotected`: at least one peer has no preshared key.
- `protected`: there is at least one peer, and every peer on every
  interface has a preshared key.
- `unknown`: no `wg` on PATH, no interface up, no peer, no right to read
  the interfaces (`wg show` needs root or administrator rights), `wg show`
  left out an interface that `wg show interfaces` lists (it skips one it
  cannot read), output pqcheck did not understand, or this account can
  write to `/var/run/wireguard` or `/run/wireguard`. In that last case
  pqcheck does not run `wg` at all: `wg` deletes the socket of a stopped
  userspace interface there, and `audit` writes no file. This is usually
  the case under `sudo` with wireguard-go (macOS, BSD).

pqcheck changes nothing. As a normal user the finding is usually
`unknown`; the check by hand below shows the same with `sudo`.

Sources: [FACTS](../FACTS.md), "WireGuard".

## Check by hand

```sh
sudo env WG_HIDE_KEYS=always wg show
sudo wg show interfaces
```

Every name in the second list should have an `interface:` block in the
first.

Under each `peer:`, a line `preshared key: (hidden)` means that peer has
a PSK. A peer without that line has none. On the WireGuard apps for macOS
and Windows, open the tunnel's configuration and look for a
`PresharedKey =` line in each `[Peer]` section; do not share or paste the
configuration, since it holds your keys.

## What to do

1. Make one PSK per peer, on one side:

   ```sh
   umask 077
   wg genpsk > peer.psk
   ```

2. Give the same PSK to the other side over a channel you trust (not the
   tunnel you are protecting, and not plain e-mail).
3. Add it on both sides in the configuration file, as `PresharedKey =
   <the key>` under that `[Peer]`; the file is what lasts. To apply it to
   a running interface without restarting it, also run `sudo wg set wg0
   peer <public key> preshared-key peer.psk`. `wg set` changes only the
   running interface: `wg-quick down` removes the interface and `up`
   builds it again from the file, so a PSK that is not in the file is
   gone. The handshake fails until both sides have the same PSK.
4. Delete `peer.psk` when both sides have it, and check again.

If your VPN provider manages the tunnel, ask it whether the tunnel uses a
PSK or another post-quantum key exchange.

## Limits

- A PSK helps only if it was made at random, shared without a classical
  key exchange an attacker could record, and kept secret. pqcheck cannot
  see how it was shared.
- Tunnels run by apps that do not use `wg` on PATH (the WireGuard apps
  for macOS and iOS, many commercial VPN clients) are not seen.
- If `wg` can read some interfaces and not others, the finding is
  `unknown`; pqcheck does not judge the ones it could read.
- Traffic recorded before the PSK was added stays exposed.
