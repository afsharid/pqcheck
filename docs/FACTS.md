# Facts

A cache of lookups that were expensive to make. Each entry names how it was
verified. Add a date to every new entry.

## Verified

### Machine observations (2026-12-03, macOS 27.2.1, Apple silicon)

- macOS ships `/etc/ssh/crypto.conf` → `crypto/apple.conf`, whose line 9 is
  `KexAlgorithms ^ecdh-sha2-nistp256`. This prepends P-256 to the client list.
  Verified by `grep` on the file.
- With that file, `ssh -G <host>` lists `ecdh-sha2-nistp256` first and
  `mlkem768x25519-sha256` second. With `ssh -F /dev/null -G <host>`, OpenSSH 10.5
  lists `mlkem768x25519-sha256` first.
- Real handshake to github.com: default config negotiates
  `ecdh-sha2-nistp256`; with `-o KexAlgorithms=^mlkem768x25519-sha256` it
  negotiates `mlkem768x25519-sha256`. Verified with `ssh -v`, no authentication.
- OpenSSH 10.5 `ssh -Q kex` includes `mlkem768x25519-sha256`,
  `mlkem768nistp256-sha256`, `sntrup761x25519-sha512`.
- `/usr/bin/openssl` on macOS is LibreSSL 3.3.6 and has no ML-KEM.
- OpenSSL 3.5.9 and 4.1.0 (Homebrew) list ML-KEM-512/768/1024,
  ML-DSA-44/65/87, SLH-DSA, and the TLS groups `X25519MLKEM768` and
  `SecP384r1MLKEM1024`. ML-KEM-1024 encapsulation and ML-DSA-87 signing ran
  successfully.
- TLS 1.3 to cloudflare.com negotiates group `X25519MLKEM768`. Verified with
  `openssl s_client -groups X25519MLKEM768`.

### Primary sources (read 2026-12-03)

- NSA advisory PP-26-4956, "Immediate Actions to Push Toward Post-Quantum",
  December 2026. Asks for an inventory, TLS 1.3 with post-quantum or hybrid
  key exchange (IETF RFC 10024), and RSA-3072 or P-384 as interim roots.
  Flags DSA, elliptic curves other than P-384/P-521, EdDSA, deprecated DH
  groups. CNSA 2.0 levels: ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512.
  https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
- NSA press release, 2026-12-02: frontier AI companies disclosed discoveries
  affecting "some cryptographic systems currently in use"; no algorithm named.
  https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
- ONCD, NSA and CISA joint statement, 2026-12-02: no "immediate and widespread
  threat" at present.
  https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/
- CIRG statement, 2026-11-30: a quasi-polynomial quantum algorithm for some
  module-lattice problems; impractical for ML-KEM and ML-DSA parameters;
  recommends continuing the transition, highest security levels, hybrids and
  agility. https://cirg.org/statements/1/
- The four papers and their Lean formalization:
  https://github.com/anthropics/formal-math/tree/main/lattices

### SSH key exchange names (read 2026-12-03)

Source of `kexTable` in `internal/sshcheck/algos.go`.

- IANA "Key Exchange Method Names" registry:
  https://www.iana.org/assignments/ssh-parameters/ssh-parameters.xhtml
  - Classical: `diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1`
    (RFC 4253 §8), `diffie-hellman-group14-sha256`,
    `diffie-hellman-group16-sha512`, `diffie-hellman-group18-sha512`
    (RFC 8268), `diffie-hellman-group-exchange-sha1`,
    `diffie-hellman-group-exchange-sha256` (RFC 4419, RFC 8270),
    `ecdh-sha2-*` (RFC 5656), `curve25519-sha256` (RFC 8731).
  - Hybrid: `sntrup761x25519-sha512` (RFC 9941, "a hybrid construction using
    both sntrup761 and X25519", https://www.rfc-editor.org/info/rfc9941);
    `mlkem768nistp256-sha256` and `mlkem768x25519-sha256` (RFC 10042, "PQ/T
    Hybrid Key Exchange", https://www.rfc-editor.org/info/rfc10042).
  - The registry also lists pure ML-KEM names (`mlkem512-sha256`,
    `mlkem768-sha256`, `mlkem1024-sha384`, draft-harrison-mlkem-ssh-01).
    They are not hybrids and are absent from `kexTable`, so pqcheck reports
    them as `unknown`.
- `curve25519-sha256@libssh.org` and `sntrup761x25519-sha512@openssh.com` are
  vendor names outside the registry. In `golang.org/x/crypto@v0.59.0`
  `ssh/kex.go` line 456 maps the libssh name to the same `curve25519sha256`
  implementation as `curve25519-sha256`. The `@openssh.com` name is listed
  by `ssh -Q kex` next to `sntrup761x25519-sha512` on OpenSSH 10.5p1.
- `ssh -Q kex`, OpenSSH_10.5p1 on this Mac, 2026-12-03, prints:
  `diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1`,
  `diffie-hellman-group14-sha256`, `diffie-hellman-group16-sha512`,
  `diffie-hellman-group18-sha512`, `diffie-hellman-group-exchange-sha1`,
  `diffie-hellman-group-exchange-sha256`, `ecdh-sha2-nistp256`,
  `ecdh-sha2-nistp384`, `ecdh-sha2-nistp521`, `mlkem768nistp256-sha256`,
  `curve25519-sha256`, `curve25519-sha256@libssh.org`,
  `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com`,
  `mlkem768x25519-sha256`. It does not print `mlkem1024nistp384-sha384`.

### golang.org/x/crypto/ssh (checked 2026-12-03, go1.27.4 darwin/arm64)

- `go list -m golang.org/x/crypto@latest` prints `v0.59.0`; its `go.mod` says
  `go 1.26.0`, so pqcheck's `go.mod` moved from `go 1.24` to `go 1.26.0`.
- v0.59.0 implements `mlkem768x25519-sha256` (`KeyExchangeMLKEM768X25519`,
  `ssh/common.go` line 62, `ssh/kex.go` line 409, `ssh/mlkem.go`).
- First version with it: v0.38.0. `grep -rl mlkem768x25519-sha256 ssh/`
  finds no file in v0.37.0 and `ssh/mlkem.go` in v0.38.0.
- `type NegotiatedAlgorithms` and `AlgorithmsConnMetadata` first appear in
  v0.39.0 (`grep` finds neither in v0.38.0).
- v0.59.0 does not implement `sntrup761x25519-sha512`,
  `mlkem768nistp256-sha256` or `mlkem1024nistp384-sha384`:
  `grep -rlE 'sntrup|mlkem768nistp256|mlkem1024nistp384'` over `ssh/` matches
  no `.go` file, only recorded OpenSSH sessions under `ssh/testdata`.
  `supportedKexAlgos` (`ssh/common.go` line 86) is `mlkem768x25519-sha256`,
  `curve25519-sha256`, `ecdh-sha2-nistp256/384/521`,
  `diffie-hellman-group14-sha256`, `diffie-hellman-group16-sha512`,
  `diffie-hellman-group-exchange-sha256`. `curve25519-sha256@libssh.org` and
  the insecure SHA-1 groups are accepted too (`ssh/kex.go` lines 423-458).
- Offered `curve25519-sha256` alone, the client also offers
  `curve25519-sha256@libssh.org` (`ssh/common.go` lines 575-583).
- The client calls `HostKeyCallback` after the key exchange finished and
  the host key signature over the exchange hash verified, and before user
  authentication (`ssh/handshake.go` `client()`, lines 829-850;
  `ssh/client.go` `clientHandshake`, lines 122-143). The callback receives no
  algorithm names.
- A key exchange mismatch returns `*AlgorithmNegotiationError` with `What`
  `"key exchange"` and `RequestedAlgorithms` set to the server's list
  (`ssh/common.go` `findCommon`, lines 397-419).
- Live check, 2026-12-03, `pqcheck verify ssh github.com` with this Mac's
  config: `negotiated ecdh-sha2-nistp256; host key ssh-ed25519
  SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU`. With the order
  `sntrup761x25519-sha512,mlkem768x25519-sha256,...` pqcheck computed
  `sntrup761x25519-sha512` from github.com's list, and
  `ssh -v -o KexAlgorithms=sntrup761x25519-sha512` printed
  `kex: algorithm: sntrup761x25519-sha512`.

### Docker image `golang:1.27` (observed 2026-12-03, linux/arm64)

Observed in that image only; it says nothing about other Linux systems.
Image digest `sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5`,
Debian GNU/Linux 13 (trixie), go1.27.4.

- `ssh -V`: `OpenSSH_10.0p2 Debian-7+deb13u4, OpenSSL 3.5.9 29 Sep 2026`.
- `ssh -G pqcheck.invalid` kexalgorithms: `mlkem768x25519-sha256,
  sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,
  curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,
  ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,
  diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,
  diffie-hellman-group14-sha256`.
- `pqcheck verify ssh github.com` there: `negotiated mlkem768x25519-sha256;
  host key ssh-ed25519 SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU`.

## Unverified

Check each before relying on it.

- Windows: which OpenSSH version ships with current Windows 11, and whether
  it offers `mlkem768x25519-sha256`. Windows TLS (Schannel) hybrid support.
- Linux: default OpenSSH and OpenSSL versions per major distribution.
- `mlkem1024nistp384-sha384`: kept in `kexTable` as a hybrid since Phase 0.
  Its primary source is being collected; until then no claim rests on it.
- Whether Go's `crypto/tls` exposes the negotiated group in
  `ConnectionState`, and from which Go version.
- age: which version adds post-quantum recipients. GnuPG 2.5: Kyber key support.
- Browsers: from which versions Chrome, Firefox, Edge and Safari enable
  `X25519MLKEM768` by default.
- Signal and iMessage: which versions enable their post-quantum protocols.
- WireGuard: post-quantum options (preshared key, Rosenpass, vendor tunnels).
