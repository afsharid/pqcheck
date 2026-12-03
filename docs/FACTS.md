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

## Unverified

Check each before relying on it.

- Windows: which OpenSSH version ships with current Windows 11, and whether
  it offers `mlkem768x25519-sha256`. Windows TLS (Schannel) hybrid support.
- Linux: default OpenSSH and OpenSSL versions per major distribution.
- Whether `golang.org/x/crypto/ssh` implements `mlkem768x25519-sha256`, and
  from which version.
- Whether Go's `crypto/tls` exposes the negotiated group in
  `ConnectionState`, and from which Go version.
- age: which version adds post-quantum recipients. GnuPG 2.5: Kyber key support.
- Browsers: from which versions Chrome, Firefox, Edge and Safari enable
  `X25519MLKEM768` by default.
- Signal and iMessage: which versions enable their post-quantum protocols.
- WireGuard: post-quantum options (preshared key, Rosenpass, vendor tunnels).
