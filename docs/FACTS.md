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
- Spellings, re-checked 2026-12-03 with `ssh -F cfg -o
  CanonicalizeHostname=no -G pqcheck.invalid` and the command `touch M`: each
  of `Match exec="…"`, `Match 'exec' '…'`, `"Match" exec "…"`,
  `Match=exec "…"`, `Match !exec "…"`, and an `Include '<path>'` or
  `Include "<path>"` of a file holding `Match exec`, exits 0 and creates `M`.
  With `SHELL=/nonexistent/x` each exits 255 with `Shell "/nonexistent/x" is
  not executable` and creates nothing.
- More spellings, re-checked 2026-12-03 on OpenSSH_10.5p1 (this Mac) with
  `ssh -F cfg -o CanonicalizeHostname=no -G pqcheck.invalid` and the command
  `touch M` (`\r` is a CR byte): `Match\rexec "…"`, `=Match exec "…"`,
  `"" Match exec "…"`, and `Include\r<path>`, `=Include <path>`,
  `"" Include <path>` of a file holding `Match exec`, and
  `Include <dir>/[!x]*` where `<dir>/a` holds it. Each exits 0 and creates
  `M`. Upstream reason (`V_10_5_P1`): `process_config_line_depth`
  (`readconf.c`) takes the keyword with `strdelim` (`misc.c`
  `strdelim_internal`, delimiters `" \t\r\n"`, `"` and `=`) and skips one
  leading empty token.
- In the `golang:1.27` image (`OpenSSH_10.0p2 Debian-7+deb13u4`), pqcheck's
  `TestRealSSHMatchExecNeverRuns` positive control created the marker for
  all 15 spellings in its tables, 2026-12-03.
- `~` inside an Include path is literal, re-checked 2026-12-03 on
  OpenSSH_10.5p1: `Include <tmp>/RUNNER~1/inc`, the same in double quotes,
  and `Include <tmp>/d~/a~*` (each target holding `Match exec "touch M"`)
  exit 0 and create `M`. `openbsd-compat/glob.c` `globtilde` (`V_10_5_P1`,
  line 371) expands `~` only when it is the pattern's first character.
- Host and Match patterns that name a probe host, re-checked 2026-12-03 on
  OpenSSH_10.5p1 with `ssh -F c -o CanonicalizeHostname=no -G <name>`, where
  `c` is `<line>`, then `KexAlgorithms mlkem768x25519-sha256`, `Host *`,
  `KexAlgorithms curve25519-sha256`; all exit 0:
  - `Host pqcheck.invalid pqcheckdefaultprobe`, `Host p*`, `Match host=pq*`,
    `Match host "pq*,x"`: both probe names get `mlkem768x25519-sha256`,
    `example.com` gets `curve25519-sha256`.
  - `Ho"st"pqcheck.invalid`: `pqcheck.invalid` gets `mlkem768x25519-sha256`,
    `pqcheckdefaultprobe` and `example.com` get `curve25519-sha256`.
- Match criteria that depend on the invocation, re-checked 2026-12-03 on
  OpenSSH_10.5p1 (all exit 0):
  - `c1` = `CanonicalizeHostname yes`, `Match canonical`,
    `KexAlgorithms curve25519-sha256`: `ssh -F c1 -G pqcheck.invalid` prints
    `kexalgorithms curve25519-sha256`; `ssh -F c1 -o CanonicalizeHostname=no
    -G pqcheck.invalid` prints the default starting `mlkem768x25519-sha256`.
  - `c4` = `Match user git`, `KexAlgorithms curve25519-sha256`:
    `ssh -F c4 -G pqcheck.invalid` prints the default starting
    `mlkem768x25519-sha256`; `ssh -F c4 -G git@pqcheck.invalid` prints
    `curve25519-sha256`.
  - `Match final` with the same line gives `curve25519-sha256` with and
    without `-o CanonicalizeHostname=no`. `Match canonical` without a
    `CanonicalizeHostname` line gives the default in both.
- An unknown KexAlgorithms name fails `ssh -G` even in a block that does
  not apply, re-checked 2026-12-03 on OpenSSH_10.5p1: a config with
  `Host github.com` / `KexAlgorithms nosuch-kex` / `Host *` /
  `KexAlgorithms curve25519-sha256` makes `ssh -F cu -G pqcheck.invalid`
  exit 255 with `Unsupported KEX algorithm "nosuch-kex"`, `cu line 2: Bad
  SSH2 KexAlgorithms 'nosuch-kex'.`
- Upstream `match.c` (`V_10_5_P1`) `match_pattern` treats `*` as any run and
  `?` as one character; `match_pattern_list` lowercases the pattern when
  asked (line 184), and `match_hostname` lowercases the host.
- `ssh -o 'KexAlgorithms=^mlkem768x25519-sha256,sntrup761x25519-sha512' -o
  CanonicalizeHostname=no -G pqcheck.invalid` exits 0 and prints
  `kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,…`:
  `^` moves listed names to the front.
- The same guard held under `OpenSSH_10.0p2 Debian-7+deb13u4` in the
  `golang:1.27` image (pqcheck's `TestRealSSHMatchExecNeverRuns`).
- Windows' own OpenSSH runs `Match exec` with `system(cmd)` and ignores
  `SHELL`: see "Win32-OpenSSH" below. pqcheck therefore scans the config files
  for `Match ... exec` before it runs `ssh -G`, on every system.

### Win32-OpenSSH (read 2026-12-03)

Sources: `https://raw.githubusercontent.com/PowerShell/openssh-portable/<tag>/<file>`,
fetched with `curl` (exit 0); GitHub API through `gh api`.

- `Match exec` ignores `SHELL`. `readconf.c` `execute_in_shell`:
  `#ifdef WINDOWS` / `return system(cmd);` at lines 541-542 (`v9.5.0.0`),
  543-544 (`v9.8.3.0`), 546-547 (`v10.0.0.0`), 540-541 (`v10.4.0.0`).
  In `v10.4.0.0`, `contrib/win32/win32compat/inc/stdlib.h` line 7 is
  `#define system w32_system`, and `contrib/win32/win32compat/misc.c`
  `w32_system` (line 2119) calls `_wsystem(command_w)` (line 2132).
- Hybrid key exchange first appears in the Windows build at `v10.0.0.0`:
  - `contrib/win32/openssh/config.h.vs` defines neither `USE_MLKEM768X25519`
    nor `USE_SNTRUP761X25519` in `v9.5.0.0` and `v9.8.3.0`; it defines both in
    `v10.0.0.0` (lines 1772, 1775) and `v10.4.0.0` (lines 1777, 1780).
  - `myproposal.h`: `v9.8.3.0` has a `#ifdef WINDOWS` block (line 27) whose
    `KEX_SERVER_KEX` starts `curve25519-sha256`. `v9.5.0.0` has no such block
    and starts with `sntrup761x25519-sha512@openssh.com`, but `kex.c` lines
    119-120 compile that entry only under `USE_SNTRUP761X25519`, and
    `readconf.c` line 2818 filters the default list with
    `match_filter_allowlist(KEX_CLIENT_KEX, all_kex)`; the effective default
    therefore starts `curve25519-sha256` (read from source, not run).
    `v10.0.0.0` and `v10.4.0.0` start `mlkem768x25519-sha256`,
    `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com`.
- Releases (https://github.com/PowerShell/Win32-OpenSSH/releases):
  `10.4.0.0p1-Preview` (2026-10-20, "Upstream changes from OpenSSH 10.1p1,
  10.2p1, 10.3p1, and 10.4p1"), `10.0.0.0p2-Preview` (2025-10-27, "Fix #2391:
  add support for mlkem768x25519-sha256 and sntrup761x25519-sha512"),
  `v9.8.3.0p2-Preview` (2025-04-18). Each body begins "This is a
  preview-release (non-production ready)".
- winget: `manifests/m/Microsoft/OpenSSH/Preview/10.4.0.0/Microsoft.OpenSSH.Preview.yaml`
  in https://github.com/microsoft/winget-pkgs says `PackageIdentifier:
  Microsoft.OpenSSH.Preview`, `PackageVersion: 10.4.0.0`. The project wiki
  (Install-Win32-OpenSSH) says Preview releases are on WinGet from release
  8.9.1.0. The supported build is the in-box Feature on Demand, serviced by
  Windows Update (Microsoft Learn, "Microsoft supports and services this
  version through Windows Update", https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse).
- Configuration paths. Microsoft Learn, "OpenSSH Server configuration"
  (ms.date 2025-08-05,
  https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_server_configuration):
  the client reads "-F", then "%userprofile%\.ssh\config", then
  "%programdata%\ssh\ssh_config".

### Linux OpenSSH client versions (read 2026-12-03)

Package pages, fetched with `curl`:

| Distribution | `openssh-client(s)` | Source |
|---|---|---|
| Debian 12 bookworm | `1:9.2p1-2+deb12u10` | https://packages.debian.org/bookworm/openssh-client |
| Debian 13 trixie | `1:10.0p1-7+deb13u4` (its `ssh -V` prints `OpenSSH_10.0p2 Debian-7+deb13u4`, see the Docker entry) | https://packages.debian.org/trixie/openssh-client |
| Ubuntu 24.04 noble | `1:9.6p1-3ubuntu13.20` | https://packages.ubuntu.com/noble-updates/openssh-client |
| Ubuntu 26.04 resolute | `1:10.2p1-2ubuntu3.8` | https://packages.ubuntu.com/resolute-updates/openssh-client |
| Fedora 44 | `openssh-10.2p1-16.fc44` (FEDORA-2026-a2ed02274a, stable 2026-10-24) | https://bodhi.fedoraproject.org/updates/?packages=openssh&releases=F44&status=stable |
| Fedora 45 | `openssh-10.6p1-1.fc45` (FEDORA-2026-844fdf9ca7, stable 2026-11-25) | same, `releases=F45` |
| RHEL 9.8 | OpenSSH 9.9 ("over OpenSSH 8.7, which was provided in RHEL 9.7") | https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/9.8_release_notes/new-features |
| RHEL 10 | OpenSSH 9.9 | https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/whats_new-rhel_10_0_new_features_and_enhancements_security |
| Arch Linux | `10.6p2-1` (built 2026-11-12) | https://archlinux.org/packages/core/x86_64/openssh/json/ |
| openSUSE Leap 16.1 | `openssh-clients-10.3p1-160100.2.4` | https://download.opensuse.org/distribution/leap/16.1/repo/oss/x86_64/ |
| openSUSE Leap 16.0 | `openssh-clients-10.0p2-160000.2.2` (base repo) | https://download.opensuse.org/distribution/leap/16.0/repo/oss/x86_64/ |

### Linux system-wide KexAlgorithms (read 2026-12-03)

- Fedora and RHEL: `0011-openssh-8.7p1-redhat.patch`
  (https://src.fedoraproject.org/rpms/openssh/raw/f45/f/0011-openssh-8.7p1-redhat.patch)
  adds to `ssh_config` `Include /etc/ssh/ssh_config.d/*.conf` (line 34) and
  `Match final all` (line 43) with `Include
  /etc/crypto-policies/back-ends/openssh.config` (line 45). `Match final
  all` is not `exec`; pqcheck's prescan passes it.
- crypto-policies `tests/outputs/DEFAULT-openssh.txt` at the commit each
  package spec names in `%global git_commit`
  (https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/raw/<commit>/tests/outputs/DEFAULT-openssh.txt):
  - Fedora 44 (`19878fea4c5f…`, spec branch `f44`), Fedora 45
    (`6488aefe8b46…`, `f45`) and CentOS Stream 10 (`4dcd294c74c0…`, `c10s`):
    `KexAlgorithms mlkem768x25519-sha256,mlkem768nistp256-sha256,mlkem1024nistp384-sha384,curve25519-sha256,…`.
    pqcheck cannot run the second and third, so `verify ssh` reports
    `unknown` when one of them would come before the negotiated algorithm.
  - CentOS Stream 9 (`65b74f7c0a5f…`, `c9s`): `KexAlgorithms
    curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,…`,
    classical only.
- RHEL 10.1 release notes: hybrid ML-KEM is "enabled in LEGACY, DEFAULT,
  and FUTURE cryptographic policies with the highest priorities"
  (https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/whats_new-rhel_10_1_new_features_and_enhancements_security).
  RHEL 9.8 release notes: `mlkem768x25519-sha256` for OpenSSH comes "when you
  use the PQ system-wide cryptographic policy".
- Debian 12 and 13: `ssh_config` on salsa.debian.org branches `bookworm` and
  `trixie` has no `KexAlgorithms` line. Ubuntu 24.04 and 26.04:
  `debian/patches/debian-config.patch` on branches `ubuntu/noble-updates` and
  `ubuntu/resolute-updates` adds no `KexAlgorithms` line. Arch Linux:
  `PKGBUILD` lines 99-101 only prepend `Include /etc/ssh/ssh_config.d/*.conf`.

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

### CI runners (run 47117108039, 2026-12-03, commit 3053c4f)

Observed on that runner image only. From `gh run view 47117108039 --log`;
https://github.com/afsharid/pqcheck/actions/runs/47117108039. The Windows
job ran on image `windows-2025-vs2026` version 20261123.321.1, "Microsoft
Windows Server 2025 10.0.26100 Datacenter", not Windows 11.

- Step "Windows ssh clients" (pwsh), `Get-Command ssh -All`:
  `C:\Windows\System32\OpenSSH\ssh.exe` (Version 9.5.6.4) and
  `C:\Program Files\Git\usr\bin\ssh.exe` (0.0.0.0).
- The in-box client: `-V` prints `OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2`.
  `-Q kex` lists `diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1`,
  `diffie-hellman-group14-sha256`, `diffie-hellman-group16-sha512`,
  `diffie-hellman-group18-sha512`, `diffie-hellman-group-exchange-sha1`,
  `diffie-hellman-group-exchange-sha256`, `ecdh-sha2-nistp256/384/521`,
  `curve25519-sha256`, `curve25519-sha256@libssh.org`: no hybrid.
  `-G pqcheck.invalid`: `kexalgorithms curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256`.
- `audit --json` (pwsh and bash steps): in-box client `unprotected`, first
  preference `curve25519-sha256`; Git's client (`OpenSSH_10.6p1, OpenSSL
  3.5.9`) `protected`, first preference `mlkem768x25519-sha256`; exit 1.
  That build of pqcheck still suggested `KexAlgorithms
  ^mlkem768x25519-sha256,sntrup761x25519-sha512` for the in-box client, whose
  `-Q kex` lists neither; commit 583159d stops that.
- `go test -v`, `TestRealSSHMatchExecNeverRuns` (one `Match exec` spelling
  at that commit): passed for both clients, so audit and verify gave
  `unknown` and created no marker. "Environment guard alone" (prescan off):
  in-box client `held=false, marker exists=true`, finding `unprotected`: the
  command ran, as `system()` predicts; Git's client `held=true, marker
  exists=false`. On Linux (`OpenSSH_10.2p1`) and macOS (`OpenSSH_10.5p1`)
  runners it held.

### CI runner, Windows (run 47121214379, 2026-12-03, commit 523e0ec)

Observed on that runner image only (`windows-2025-vs2026` 20261129.326.1,
Windows Server 2025). From `gh run view 47121214379 --log`, `go test -v`,
`TestRealSSHMatchExecNeverRuns`;
https://github.com/afsharid/pqcheck/actions/runs/47121214379. The job failed
on `TestPrescanFindsMatchExec` and `TestPrescanTable`: the temporary
directory `C:\Users\RUNNER~1\…` hit pqcheck's then rule against `~`
inside an Include path.

- Windows' own ssh (`OpenSSH_for_Windows_9.5p2`): the positive control
  created the marker for 14 of the 15 spellings. `Match 'exec' '…'` did not:
  exit 255, `Unsupported Match attribute 'exec'`. With the prescan off
  ("environment guard alone") the marker appeared for the same 14; the
  guard held only where ssh had already refused the line.
- Git for Windows' ssh (`OpenSSH_10.6p1`): the control created the marker
  for all 9 `Match` spellings, including `Match 'exec' '…'`, and the guard
  held for all 9. None of the 6 `Include` spellings, each naming a
  `C:/Users/RUNNER~1/…` path, created the marker.
- For both clients, audit and verify gave `unknown` and left no marker for
  every spelling.

### CI runner, Windows (run 47125149826, 2026-12-03, commit f50ea30)

Observed on that runner image only. From `gh run view 47125149826 --log`,
`go test -v`; https://github.com/afsharid/pqcheck/actions/runs/47125149826.

- The job failed on one test: `TestRealSSHProbePatterns` for
  `C:\Windows\System32\OpenSSH\ssh.exe`, line
  `matchexec_test.go:231: control: got {… Status:unknown …
  Detail:could not read the effective SSH configuration: ssh -G: exit status
  255 …}`. That control config named `mlkem768x25519-sha256` in a
  `Host github.com` block; this client's `-Q kex` (run 47117108039) lists no
  such name, and an unknown name fails `ssh -G` on OpenSSH_10.5p1 even in an
  inactive block (above). The log does not hold ssh's own stderr. The
  control now names only algorithms every client lists.
- `TestRealSSHMatchExecNeverRuns`, Windows-only Include spellings. Windows'
  own ssh: `windows backslash` created the marker; `windows driveless` and
  `windows upper glob` did not (err nil). Git for Windows' ssh: none of the
  Include spellings created it, the three Windows ones included.

## Unverified

Check each before relying on it.

- Windows 11: which OpenSSH version ships in-box, and whether it offers
  `mlkem768x25519-sha256`. Microsoft does not publish the version string (no
  primary source found), no Windows 11 machine was available, and CI shows
  the Windows Server 2025 image only (`OpenSSH_for_Windows_9.5p2`, above).
  User reports such as Win32-OpenSSH issue 2460 are not primary sources.
- Windows TLS (Schannel) hybrid support. Belongs to Phase 2.
- Linux: default OpenSSL versions per distribution. Not looked up this round.
- openSUSE Leap 16.1: whether `openssh-clients` includes the crypto-policies
  back end in `ssh_config`. Its package sources on build.opensuse.org were not
  reachable to the researcher (HTTP 403), and pqcheck did not check them.
- RHEL point releases other than 9.8 and 10.0/10.1, and exact RHEL RPM
  releases: RHEL repositories need a subscription; CentOS Stream specs are
  used as proxies above.
- Whether Go's `crypto/tls` exposes the negotiated group in
  `ConnectionState`, and from which Go version.
- age: which version adds post-quantum recipients. GnuPG 2.5: Kyber key support.
- Browsers: from which versions Chrome, Firefox, Edge and Safari enable
  `X25519MLKEM768` by default.
- Signal and iMessage: which versions enable their post-quantum protocols.
- WireGuard: post-quantum options (preshared key, Rosenpass, vendor tunnels).
