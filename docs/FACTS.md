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
    `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384` and
    `mlkem768x25519-sha256` (RFC 10042 §2.3, "PQ/T Hybrid Key Exchange Method
    Names", which defines exactly these three; IANA lists all three with
    reference RFC 10042, https://www.rfc-editor.org/info/rfc10042).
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
- Upstream OpenSSH does not implement `mlkem1024nistp384-sha384` as of tag
  `V_10_6_P2`: neither `kex-names.c` nor `kex.h` at that tag contains it
  (`grep -c 1024 kex.h` → 0; the one match in `kex-names.c` is a length
  limit). Fetched from
  `https://raw.githubusercontent.com/openssh/openssh-portable/V_10_6_P2/`.

### OpenSSH history (read 2026-12-03)

- Release notes, https://www.openssh.com/txt/release-N:
  - 8.5: `sntrup761x25519-sha512@openssh.com` replaces
    `sntrup4591761x25519-sha512@tinyssh.org`; both disabled by default.
  - 8.9: `sntrup761x25519-sha512@openssh.com` added to the default
    KexAlgorithms list, "after the ECDH methods but before the prime-group DH
    ones".
  - 9.0: "use the hybrid Streamlined NTRU Prime + x25519 key exchange
    method by default".
  - 9.9: `mlkem768x25519-sha256` "is available by default"; the sntrup
    method is "now also available under this name `sntrup761x25519-sha512`".
  - 10.0: `mlkem768x25519-sha256` "is now used by default for key agreement".
- `myproposal.h` `KEX_SERVER_KEX` (which `KEX_CLIENT_KEX` extends),
  `https://raw.githubusercontent.com/openssh/openssh-portable/<tag>/myproposal.h`:
  `V_9_9_P1` starts `sntrup761x25519-sha512`,
  `sntrup761x25519-sha512@openssh.com`, `mlkem768x25519-sha256`;
  `V_10_0_P1`, `V_10_4_P1`, `V_10_5_P1` and `V_10_6_P2` start
  `mlkem768x25519-sha256`, `sntrup761x25519-sha512`,
  `sntrup761x25519-sha512@openssh.com`, then `curve25519-sha256`.
- `mlkem768nistp256-sha256`: `kex-names.c` line 70 at `V_10_5_P1` lists
  `KEX_MLKEM768NISTP256_SHA256`, defined as `"mlkem768nistp256-sha256"` in
  `kex.h` line 61; `V_10_4_P1` has neither. It is not in the default list:
  `myproposal.h` at `V_10_5_P1` and `V_10_6_P2` does not contain it.

### `ssh -G` side effects (observed 2026-12-03, OpenSSH_10.5p1, this Mac)

- With a config holding `Match exec "touch M"`, `ssh -F cfg -G
  pqcheck.invalid` exits 0 and creates `M`.
- `SHELL=/nonexistent/x ssh -F cfg -G pqcheck.invalid` exits 255 with
  `Shell "/nonexistent/x" is not executable: No such file or directory`, and
  `M` is not created. With a config without `Match exec` the same
  environment exits 0 and prints `kexalgorithms`.
- With `CanonicalizeHostname yes` and `CanonicalDomains example.com`,
  `ssh -vvv -G pqcheck` logs `resolve_canonicalize: attempting "pqcheck" =>
  "pqcheck.example.com."` (a DNS lookup). With `-o CanonicalizeHostname=no`
  it logs no `resolve_canonicalize` line and prints
  `canonicalizehostname false`.
- The same guard held under `OpenSSH_10.0p2 Debian-7+deb13u4` in the
  `golang:1.27` image (pqcheck's `TestRealSSHMatchExecNeverRuns`).
- Windows' own OpenSSH runs `Match exec` with `system(cmd)` and ignores
  `SHELL`: `readconf.c` `execute_in_shell`, lines 540-541, `#ifdef WINDOWS
  return system(cmd);`, PowerShell/openssh-portable commit
  `0172cc6adb99d8b4324b8f0391b5b1fd6f39b2c6` (branch `latestw_all`).
  pqcheck therefore also scans the config files for `Match ... exec` before
  it runs `ssh -G`.

### CI runners (run 47111717374, 2026-12-03, commit 2e40db7)

Observed on those runner images only. From
`gh run view 47111717374 --log`, step "audit --json on this runner";
https://github.com/afsharid/pqcheck/actions/runs/47111717374

- ubuntu-latest: `OpenSSH_10.2p1 Ubuntu-2ubuntu3.8, OpenSSL 3.5.5 27 Jan 2026`,
  first preference `mlkem768x25519-sha256`, exit 0.
- macos-latest: `OpenSSH_10.5p1, LibreSSL 3.3.6`, first preference
  `ecdh-sha2-nistp256`, exit 1.
- windows-latest, bash step: `OpenSSH_10.6p1, OpenSSL 3.5.9 29 Sep 2026`,
  first preference `mlkem768x25519-sha256`, exit 0. That is the ssh Git for
  Windows puts first on bash's PATH, not Windows' own OpenSSH.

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
- `golang.org/x/crypto/ssh/knownhosts` (v0.59.0) returns `*KeyError` with an
  empty `Want` for an unknown host and the recorded keys otherwise, and
  `*RevokedError` for an `@revoked` key (`knownhosts.go` lines 326-397).
  `New` fails on a file it cannot open (line 447).
- Live check, 2026-12-03, `pqcheck verify ssh github.com` with this Mac's
  config: `negotiated ecdh-sha2-nistp256; host key ssh-ed25519
  SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU`.
  `ssh -v -o KexAlgorithms=sntrup761x25519-sha512` to github.com printed
  `kex: algorithm: sntrup761x25519-sha512`, so github.com offers sntrup.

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
  host key ssh-ed25519 SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU`;
  `unknown` with no known_hosts file, `protected` after writing GitHub's
  ed25519 key to `~/.ssh/known_hosts` in the container.

## Unverified

Check each before relying on it.

- Windows: which OpenSSH version ships with current Windows 11, and whether
  it offers `mlkem768x25519-sha256`. Windows TLS (Schannel) hybrid support.
- Linux: default OpenSSH and OpenSSL versions per major distribution.
- Whether Go's `crypto/tls` exposes the negotiated group in
  `ConnectionState`, and from which Go version.
- age: which version adds post-quantum recipients. GnuPG 2.5: Kyber key support.
- Browsers: from which versions Chrome, Firefox, Edge and Safari enable
  `X25519MLKEM768` by default.
- Signal and iMessage: which versions enable their post-quantum protocols.
- WireGuard: post-quantum options (preshared key, Rosenpass, vendor tunnels).
