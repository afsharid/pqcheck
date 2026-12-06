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
- Line forms real `ssh` accepts that pqcheck's `fix` refuses to edit,
  checked 2026-12-06 with `ssh -F cfg -o CanonicalizeHostname=no -G
  pqcheck.invalid` (each config holds one form plus `KexAlgorithms
  curve25519-sha256`; all exit 0 and print a `kexalgorithms` line): on
  OpenSSH_10.5p1 (this Mac) — `"Host" foo`, `"KexAlgorithms"
  curve25519-sha256`, `"User" alice`, `=Host * !ad`, `  =KexAlgorithms
  curve25519-sha256`, `"" Host foo`, `Ho"st" foo`, `Host "*"`, `Host
  "foo"`, `Host \*`, `Host * =!ad`, `Host = = * !ad`, `Host #comment`,
  `Match host "a,b"`, `Match host="a,b"`, `Match host 'a,b'`, `Match
  "host" a`, `Match 'host' a`, `Host\rfoo`, `User alice\x00`, and quoted
  keyword/value variants. Upstream reason (`V_10_5_P1`): `readconf.c`
  `process_config_line_depth` takes the keyword with `strdelim`
  (`misc.c` `strdelim_internal`, delimiters `" \t\r\n"`, `"` and `=`) and
  skips one leading empty token, so `=KexAlgorithms` names the same
  keyword and `"KexAlgorithms"` is read unquoted — while a text-level
  edit keyed on the first word sees neither. `strdelim` also splits a
  `Host` argument on `=` — `Host * =!ad` stops at the `=`: the empty
  token ends the argument loop, `!ad` is never read, and the block
  applies to `ad` too (verified 2026-12-06 on OpenSSH_10.5p1:
  `ssh -F c -o CanonicalizeHostname=no -G ad` prints the block's
  `kexalgorithms`) — and `Match`
  `host`/`originalhost` take comma lists inside quotes. pqcheck edits a
  file only when every line is blank, a `#` comment, or `keyword
  (whitespace|=) value` with the keyword ASCII letters and digits only,
  and a `Host`/`Match` line holding no `"`, `'` or `\`. The same forms
  run in CI against `TestFixRealSSHRefusedForms` on the four packaged
  clients, Windows' in-box `OpenSSH_for_Windows_9.5p2` included. One
  version split, observed 2026-12-06: OpenSSH 9.2p1 (Debian Bookworm)
  does not strip quotes from a Match *criterion name* — `Match 'host' x`
  and `Match 'exec' …` exit 255 (`Unsupported Match attribute 'exec'`),
  while `Match host 'a,b'` and `Match "host" x` are accepted; 10.0p2 and
  10.5p1 accept all four (the accepting boundary between 9.2 and 10.0 is
  not verified).
- A Match token's `=` handling is version-split, checked 2026-12-06:
  OpenSSH 9.2p1 (Debian Bookworm) splits a criterion at every `=`
  (`readconf.c` `match_cfg_line`), so `Match !localuser=nosuch=host
  app.example`, `Match host=app.example=all`, `Match
  originalhost=app.example=all`, `Match final=host app.example`, `Match
  canonical=host app.example` and `Match host=app.example=#comment` are
  all accepted and a host they name keeps its classical order; 10.0p2 and
  10.5p1 accept the `host=name=all` and `host=name=#comment` forms (read
  as one literal name) but reject the `localuser`, `final` and
  `canonical` ones. `fix` refuses every `=`-bearing `Match` line on all
  versions; `TestFixRealSSHMatchMultiEquals` runs whichever subset each
  client accepts.
- `strdelim`'s whitespace is `" \t\r\n"` alone, checked 2026-12-06 on
  OpenSSH_10.5p1: a form feed ends a `KexAlgorithms` line
  (`KexAlgorithms curve25519-sha256\f` and
  `curve25519-sha256,sntrup761x25519-sha512\f` are accepted), while
  `Host bar\vfoo` and `Host bar\xc2\xa0foo` are single patterns — Go's
  `strings.Fields` splits all three wrongly. `fix` refuses ASCII control
  bytes on every non-comment line and accepts only printable ASCII and
  TAB on `Host` and `Match` lines.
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
- pqcheck runs ssh only with `-V`, `-Q kex` and `-G` (round U, U4). At
  OpenSSH `V_10_2_P1`
  ([ssh.c L949-L952](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/ssh.c#L949-L952),
  [L837](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/ssh.c#L837),
  [L887](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/ssh.c#L887),
  [L1660-L1662](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/ssh.c#L1660-L1662))
  `-V` prints the version and calls `exit(0)`, `-Q` prints its list and
  calls `exit(0)`, and `-G` calls `dump_client_config` and `exit(0)` before
  `ssh_connect` (L1723). Observed 2026-12-04 in `golang:1.27`
  (`OpenSSH_10.0p2 Debian-7+deb13u4`, `--network none`, a fake `HOME`): with
  a config holding `ProxyCommand touch /tmp/P`, `LocalCommand touch /tmp/L`,
  `PermitLocalCommand yes` and `KnownHostsCommand /usr/bin/touch /tmp/K`,
  `ssh -V`, `ssh -F cfg -Q kex`, `ssh -F cfg -v -G h` and `ssh -F cfg -G h`
  each exit 0, `-G` prints `proxycommand touch /tmp/P`, and none of the three
  files exists afterwards; with `ProxyJump x`, `ssh -F cfg -v -G h` exits 0
  and prints `proxyjump x`. pqcheck's tests replace ssh with `fakeSSHRaw`,
  which fails a test that runs ssh with none of the three.
- Stopping ssh (round S, S4; `go doc os/exec.Cmd`, go1.27.4, read
  2026-12-04): "By default, CommandContext sets Cancel to call the Kill
  method on the command's Process", and after `WaitDelay` a child that has
  not exited "will be terminated using os.Process.Kill", then the pipes are
  closed. Both act on ssh's own process only; `runSSH` sets no process
  group. `TestRunSSHWaitDelay` (POSIX) observes a grandchild that a fake
  ssh started still running after `runSSH` returned.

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
- `Config.SetDefaults` drops a configured `KeyExchanges` name with no
  `kexAlgoMap` entry before it reaches KEXINIT (`ssh/common.go` lines
  575-584). Under `GODEBUG=fips140=on` the map registers only
  `mlkem768x25519-sha256` and the ECDH groups (`ssh/kex.go` `init`, lines
  407-417), so `curve25519-sha256` never reaches the wire even when the
  client lists it first — while `SupportedAlgorithms()` still names it,
  being a static list. Measured 2026-12-05 in
  `TestVerifyFIPSDropsPreferredClassical` (go1.27.4): a pqcheck client
  preferring `curve25519-sha256` negotiated `mlkem768x25519-sha256`.
- v0.59.0 implements pure ML-DSA host keys `ssh-mldsa-44`,
  `ssh-mldsa-65`, `ssh-mldsa-87` (`ssh/mldsa.go`, build-tagged
  `go1.27 && !fips140v1.0` — absent under Go 1.26 or a `fips140v1.0`
  toolchain, `ssh/mldsa_unsupported.go`; `ssh/keys.go` lines 52-56) and
  certificates `ssh-mldsa-{44,65,87}-cert-v01@golang.org`
  (`ssh/certs.go` lines 41-43). OpenSSH 10.6p1 (`V_10_6_P1`) and 10.6p2
  (`V_10_6_P2`) implement only the hybrid `ssh-mldsa44-ed25519` and
  `ssh-mldsa44-ed25519-cert` — `myproposal.h` lines 53, 63 and 97 and
  `sshkey.c` lines 96-97 at
  [V_10_6_P2](https://raw.githubusercontent.com/openssh/openssh-portable/V_10_6_P2/myproposal.h).
  The claim "OpenSSH 10.6's new host key is unsupported by
  x/crypto@v0.59.0" still holds, but `ssh-mldsa44-ed25519` is last in
  `KEX_DEFAULT_PK_ALG`, so a 10.6 server also offers classical keys and
  the key-exchange observation under review 1 is unaffected; only an
  endpoint whose sole host key is `ssh-mldsa44-ed25519` ends `unknown`.
- A key exchange mismatch returns `*AlgorithmNegotiationError` with `What`
  `"key exchange"` and `RequestedAlgorithms` set to the server's list
  (`ssh/common.go` `findCommon`, lines 397-419).
- `golang.org/x/crypto/ssh/knownhosts` (v0.59.0) returns `*KeyError` with an
  empty `Want` for an unknown host and the recorded keys otherwise, and
  `*RevokedError` for an `@revoked` key (`knownhosts.go` lines 326-397).
  `New` fails on a file it cannot open (line 447).
- Live check, 2026-12-03, `pqcheck verify ssh github.com` with this Mac's
  config: `negotiated ecdh-sha2-nistp256; host key ssh-ed25519
  SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU` (the evidence form
  before review 1; today it is `negotiated ecdh-sha2-nistp256; connected
  to <ip>:<port>` plus an `identity` line, see "verify ssh checks the key
  exchange only").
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
  ed25519 key to `~/.ssh/known_hosts` in the container — the behaviour
  before review 1; since then the result is `protected` on that evidence
  (today with `connected to <ip>:<port>`) whatever known_hosts holds,
  and the `identity` line says the host key was not checked (see "verify
  ssh checks the key exchange only").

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

### TLS supported groups (read 2026-12-03)

Source of `tlsGroupTable` in `internal/tlscheck/groups.go`.

- IANA "TLS Supported Groups",
  https://www.iana.org/assignments/tls-parameters/tls-parameters-8.csv
  (fetched with `curl`, exit 0). Rows, verbatim:
  - `4587,SecP256r1MLKEM768,Y,N,[RFC 10024],Combining secp256r1 ECDH with ML-KEM-768`
  - `4588,X25519MLKEM768,Y,Y,[RFC 10024],Combining X25519 ECDH with ML-KEM-768`
  - `4589,SecP384r1MLKEM1024,Y,N,[RFC 10024],Combining secp384r1 ECDH with ML-KEM-1024`
  - `25497,X25519Kyber768Draft00 (OBSOLETE),Y,D,[draft-tls-westerbaan-xyber768d00-02]; [RFC 10024],Pre-standards version of Kyber768. Obsoleted by [RFC 10024].`
  - Classical: `23,secp256r1,Y,Y,[RFC 8422],`, `24,secp384r1,Y,Y,[RFC 8422],`,
    `25,secp521r1,Y,N,[RFC 8422],`, `29,x25519,Y,Y,[RFC 9846]; [RFC 8422],`.
  - Pure ML-KEM: `512,MLKEM512,…`, `513,MLKEM768,…`, `514,MLKEM1024,…`
    (`[RFC-ietf-tls-mlkem-10]`, Recommended `N`). Not hybrids; not offered.
- RFC 10024, https://www.rfc-editor.org/rfc/rfc10024.txt: header
  `Request for Comments: 10024`, `Category: Standards Track`, `August 2026`,
  title "Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for
  TLS 1.3". The groups are TLS 1.3 only.

### Go crypto/tls (checked 2026-12-03)

- `ConnectionState.CurveID` exists from Go 1.25. Go 1.25 release notes,
  https://go.dev/doc/go1.25: "The new ConnectionState.CurveID field exposes
  the key exchange mechanism used to establish the connection."
  `src/crypto/tls/common.go` on `release-branch.go1.24` has no exported
  `CurveID CurveID` field in `ConnectionState`; `release-branch.go1.25`
  (line 254) and `release-branch.go1.26` (line 266) have it. go1.27.4
  `common.go` line 270: "If a legacy RSA key exchange is used, this value is
  zero." pqcheck needs Go 1.26 (`go.mod`) for the SecP hybrid constants.
- The order of `Config.CurvePreferences` is ignored (go1.27.4 `common.go`
  lines 809-811: "The order of the list is ignored, and key exchange
  mechanisms are chosen from this list using an internal preference order").
- GODEBUG with an explicit `CurvePreferences` differs between versions:
  - Go 1.26 (`release-branch.go1.26`, `common.go` lines 1270-1286,
    `defaults.go` lines 21-35): `curvePreferences` starts from
    `defaultCurvePreferences()`, which drops all hybrids under
    `tlsmlkem=0` and the SecP ones under `tlssecpmlkem=0`, then keeps
    only entries in `Config.CurvePreferences`. Explicit hybrids are dropped.
  - Go 1.27 release notes, https://go.dev/doc/go1.27: "Post-quantum hybrid
    key exchanges can now be explicitly enabled in Config.CurvePreferences
    even if the tlsmlkem=0 or tlssecpmlkem=0 GODEBUG options are used."
    go1.27.4 `common.go` `supportsCurve` (line 1287) applies
    `defaultCurveEnabled` only when `CurvePreferences` is empty.
  - Measured 2026-12-03 on this Mac with pqcheck's group list against
    pq.cloudflareresearch.com:443: go1.27.4 with `GODEBUG=tlsmlkem=0` and
    with `tlssecpmlkem=0` negotiated `X25519MLKEM768 (0x11EC)`; go1.26.0
    (`GOTOOLCHAIN=go1.26.0`) negotiated `X25519 (0x001D)` with
    `tlsmlkem=0` and `X25519MLKEM768` with `tlssecpmlkem=0`.
    `TestGODEBUGNeverYieldsUnprotected` gives `unknown` under go1.26.0
    `tlsmlkem=0` and `protected` under go1.27.4.
  - pqcheck therefore reads the `supported_groups` extension of the
    ClientHello it wrote and treats a classical result as `unknown` when a
    hybrid in its table was not offered.

### TLS handshakes (observed 2026-12-03, this Mac, go1.27.4)

`pqcheck verify tls <target>` (built from commit 3d69230) and a plain
`tls.Dial` with the same group list gave:

| Target | Result |
|---|---|
| pq.cloudflareresearch.com:443 | TLS 1.3, `X25519MLKEM768 (0x11EC)`, protected, exit 0 |
| cloudflare.com:443, google.com:443, example.com:443 | TLS 1.3, `X25519MLKEM768 (0x11EC)` (`tls.Dial`) |
| github.com:443 | TLS 1.3, `x25519 (0x001D)`, unprotected, exit 1 |
| tls-v1-2.badssl.com:1012 | TLS 1.2, `secp256r1 (0x0017)`, unprotected, exit 1 |
| badssl.com:443 | `tls.Dial`: connection reset by peer; `verify tls` minutes later: TLS 1.2, `secp256r1`, unprotected |
| test.openquantumsafe.org:6006 | certificate not trusted (`oqstest_intermediate_ecdsap256`), unknown, exit 1 |
| example.com:9 | `dial tcp …:9: i/o timeout`, unknown, exit 1 |

CI run 47132938816 (2026-12-03, head 291674d,
https://github.com/afsharid/pqcheck/actions/runs/47132938816): step
"verify tls against a post-quantum server" printed `[protected]`,
`negotiated X25519MLKEM768 (0x11EC), TLS 1.3; certificate verified for
pq.cloudflareresearch.com`, `try 1 exit code: 0` on ubuntu-latest and
macos-latest; `verify tls github.com` printed `[unprotected]`, exit code 1,
on both. The Windows job did not reach these steps.

A dropped handshake on Windows: in the same run, windows-latest (Go 1.26.0)
reported `wsarecv: An established connection was aborted by the software in
your host machine.` when the test server closed during the handshake. Go's
`syscall/types_windows.go` (go1.27.4, lines 33-34) defines
`WSAECONNABORTED Errno = 10053` and `WSAECONNRESET Errno = 10054`, while
`zerrors_windows.go` defines `ECONNRESET` and `ECONNABORTED` as
`APPLICATION_ERROR + iota` (`APPLICATION_ERROR = 1 << 29`, line 13), and
`Errno.Is` (`syscall_windows.go` line 189) maps neither. So
`errors.Is(err, syscall.ECONNRESET)` does not match a Winsock reset;
pqcheck compares the error numbers 10053 and 10054 on Windows.

In the `golang:1.27` image (linux/arm64), `verify tls
pq.cloudflareresearch.com` gave the same protected result, exit 0.

Public test servers: https://pq.cloudflareresearch.com/ lists
`4588: [true, "X25519MLKEM768"]` in its page source (fetched 2026-12-03).
No operator documents a permanent TLS 1.3 classical-only server; pqcheck's
classical test server is in-process.

### Browser defaults (read 2026-12-03)

Source of `browserTable` in `internal/browsercheck/table.go`. Desktop
builds; the same on macOS, Windows and Linux unless noted.

- Chrome, threshold 131. Chromium
  `components/policy/resources/templates/policy_definitions/Miscellaneous/PostQuantumKeyAgreementEnabled.yaml`
  (https://raw.githubusercontent.com/chromium/chromium/main/…): "Prior to
  … 131, the algorithm was Kyber, an earlier draft iteration of the
  standard."; `deprecated: true`; `supported_on: - chrome.*:116-146`.
  Chrome Platform Status 5257822742249472
  (https://chromestatus.com/api/v0/features/5257822742249472): "Chrome 124
  enabled by default on all desktop platforms a new post-quantum secure TLS
  key encapsulation mechanism X25519Kyber768". Google Security Blog,
  2024-09 (vendor blog): in Chrome 131 "Chrome will offer a key share
  prediction for hybrid ML-KEM (codepoint 0x11EC)" and "will no longer
  support hybrid Kyber (codepoint 0x6399)". So 124-130 offered only
  `X25519Kyber768Draft00`, which IANA marks obsolete.
- Edge, threshold 131. Microsoft Edge stable release notes archive
  (https://learn.microsoft.com/en-us/deployedge/microsoft-edge-relnote-archive-stable-channel),
  "Version 131.0.2903.48: November 14, 2024": "Edge switches from supporting
  Kyber to ML-KEM.", "Edge offers a key share prediction for hybrid ML-KEM
  (codepoint 0x11EC).", "Edge will no longer support hybrid Kyber (codepoint
  0x6399)." When Edge first enabled Kyber is not stated there.
- Firefox, threshold 132, HTTP/3 from 135. Release notes 132.0
  (https://www.firefox.com/en-US/firefox/132.0/releasenotes/): "Added
  support for a post-quantum key exchange mechanism for TLS 1.3
  (mlkem768x25519) which secures communications against advanced /
  long-term threats." 135.0: "Added support for a post-quantum key exchange
  mechanism (mlkem768x25519) for HTTP/3." `StaticPrefList.yaml` at
  `FIREFOX_132_0_RELEASE` line 15661: `security.tls.enable_kyber`, `value:
  @IS_NOT_ANDROID@`; at `FIREFOX_131_0_RELEASE` line 15560 the desktop
  value is `@IS_NIGHTLY_BUILD@` (off in release builds).
- Safari, by macOS version, threshold macOS 26. Apple support article
  122756 (https://support.apple.com/en-us/122756): "In iOS 26, iPadOS 26,
  macOS Tahoe 26, and visionOS 26, TLS-protected connections will
  automatically advertise support for hybrid, quantum-secure key exchange in
  TLS 1.3." and "The ClientHello message from … macOS Tahoe 26 … will
  include X25519MLKEM768 in the supported_groups extension". The same
  article: "may fail to connect to some legacy servers due to an incorrect
  TLS implementation that fails to read large ClientHello messages"
  (source of `verify tls`'s hint on a dropped handshake).
- Brave, Chromium, Opera, Vivaldi: no row with a threshold. Brave reports
  the Chromium version it builds on, but pqcheck has no primary source that
  these builds keep Chromium's default; they are `unknown`.

### plutil writes (observed 2026-12-03)

`machine.PlistString` hands a binary property list to `/usr/bin/plutil
-extract <key> raw -o - <file>`. Each package passes its own allow-listed
runner, and `machine.PlutilExtract` accepts only that form: six arguments,
a key not starting with `-`, `-o -` (standard output) and an absolute file.
browsercheck and msgcheck both use it; no package calls plutil another way.

Observed on this Mac (macOS 27.2.1, build 26B131, `/usr/bin/plutil`
root:wheel, 1023744 bytes) under `/usr/bin/sandbox-exec` with the profile

```
(version 1)
(allow default)
(deny file-write* (with send-signal SIGKILL))
(allow file-write-data (literal "/dev/null") (literal "/dev/stdout") (literal "/dev/dtracehelper"))
```

run as `env -i LC_ALL=C HOME=<temp>/h /usr/bin/sandbox-exec -f p.sb
/usr/bin/plutil -extract CFBundleShortVersionString raw -o - <file>`,
where the files were read-only copies of Safari's Info.plist, one XML and
one converted to `binary1` (first bytes `bplist00`):

- XML: printed `27.2`, exit 0; binary: printed `27.2`, exit 0;
- binary, key `NoSuchKey`: "Could not extract value, error: No value at
  that key path or invalid key path: NoSuchKey", exit 1;
- `/usr/bin/touch <temp>/h/x` under the same profile: killed, exit 137, so
  the profile does kill a writer;
- `ls -laT` of the temp HOME and the work directory before and after:
  unchanged except the two listing files themselves.

A process that tried any file write other than to those device files would
have been killed; plutil was not. `sandbox-exec` is deprecated and its
profile language is not documented by Apple, so this is an observation on
one macOS release, not a guarantee.

### Reading browser versions (checked 2026-12-03)

- macOS: `CFBundleShortVersionString` in `<App>.app/Contents/Info.plist`.
  On this Mac (macOS 27.2.1) the Info.plist of Google Chrome, Safari and
  Brave Browser is XML (`<?xml` first bytes); `plutil -extract
  CFBundleShortVersionString raw -o - <plist>` printed `158.0.8127.89`,
  `27.2`, `158.1.100.59` (exit 0) and pqcheck's XML reader read the same.
  `plutil -extract ProductVersion raw -o -
  /System/Library/CoreServices/SystemVersion.plist` printed `27.2.1`, as
  does `sw_vers`. Binary plists go through plutil, run only as in
  "plutil writes" below.
- Linux, `golang:1.27` image after `apt-get install firefox-esr chromium`:
  `dpkg-query -W -f='${db:Status-Abbrev} ${Version}' firefox-esr` printed
  `ii  153.8.0esr-1~deb13u1`, `chromium` `ii  156.0.8078.114-1~deb13u1`,
  `google-chrome-stable` exit 1 "no packages found".
  `/usr/lib/firefox-esr/application.ini` `[App]` holds `Version=153.8.0`.
  pqcheck's audit there reported Firefox 153.8.0 and Chromium
  156.0.8078.114.
- CI run 47132938816 (2026-12-03, PR 2, head 291674d), step "audit --json
  on this runner", https://github.com/afsharid/pqcheck/actions/runs/47132938816;
  observed on those runner images only:
  - ubuntu-latest (image `ubuntu-26.04`, version 20261129.15.1):
    `dpkg-query package google-chrome-stable (158.0.8127.88-1)`,
    `dpkg-query package microsoft-edge-stable (158.0.4370.45-1)`,
    `dpkg-query package firefox (161.0+build1-0ubuntu0.26.04.1~mt1)` and
    `[App] Version in /usr/lib/firefox/application.ini` `161.0`. That build
    of pqcheck cut the dpkg string at its first hyphen, could not parse
    `161.0+build1` and reported Firefox twice; commit e44e9d3 reads it as
    161.0, which the same runner's application.ini confirms.
  - macos-latest (image `macos-26-arm64`, version 20261130.0538.1):
    `CFBundleShortVersionString` in `Info.plist`: Google Chrome
    `158.0.8127.89`, Microsoft Edge `158.0.4370.45`, Firefox `161.0`,
    Safari `27.2`; `ProductVersion` in `SystemVersion.plist` `26.7.2`.
  - windows-latest failed in `go test` before the audit step, so no Windows
    browser location was observed.
- CI run 47134905773 (2026-12-03, head 7bdd537), windows-latest, image
  `windows-2025-vs2026` version 20261123.321.1, "Microsoft Windows Server
  2025" 10.0.26100; https://github.com/afsharid/pqcheck/actions/runs/47134905773.
  Observed on that image only, with that build's `reg.exe` reader. Steps
  "audit --json on this runner" (bash) and "Windows ssh clients" (pwsh) both
  printed:
  - `Google Chrome 158.0.8127.89, read from
    HKLM\SOFTWARE\WOW6432Node\Google\Update\Clients\{8A69D345-D564-463C-AFF1-A69D9E530F96}
    value pv; version-named directory in C:\Program Files\Google\Chrome\Application`
  - `Microsoft Edge 158.0.4370.33, read from
    HKLM\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}
    value pv; version-named directory in C:\Program Files (x86)\Microsoft\Edge\Application`
  - `Mozilla Firefox 160.0.1, read from HKLM\SOFTWARE\Mozilla\Mozilla Firefox
    value CurrentVersion; [App] Version in C:\Program Files\Mozilla Firefox\application.ini`
  - No `BLBeacon` value and no Brave, Chromium, Opera or Vivaldi install.
  Step "verify tls against a post-quantum server": `[protected]`,
  `negotiated X25519MLKEM768 (0x11EC), TLS 1.3; certificate verified for
  pq.cloudflareresearch.com`, `try 1 exit code: 0`. Step "verify tls
  github.com": `[unprotected]`, `negotiated x25519 (0x001D), TLS 1.3`,
  `exit code: 1`. In `go test -v` (Go 1.26.0),
  `TestConnectionFailuresAreUnknown/server_closes_during_handshake` and
  `TestDroppedClassifiesByNumber` passed, and
  `TestGODEBUGNeverYieldsUnprotected` logged `tlsmlkem=0: unknown,
  negotiated x25519` and `tlssecpmlkem=0: protected, negotiated
  X25519MLKEM768`.
- Debian version syntax, Debian Policy §5.6.12
  (https://www.debian.org/doc/debian-policy/ch-controlfields.html#version,
  read 2026-12-03): "The format is: [epoch:]upstream_version[-debian_revision]";
  the epoch "is a single (generally small) unsigned integer"; the
  upstream_version "must contain only alphanumerics and the characters . + -
  ~ (full stop, plus, hyphen, tilde)"; "The package management system will
  break the version number apart at the last hyphen in the string (if there
  is one) to determine the upstream_version and debian_revision." §5.6.12.1
  describes the "+really" convention: "if you uploaded 2.3-3 and now you need
  to go backwards to upstream 2.2, call your reverting upload something like
  2.3+really2.2-1". Policy does not define what follows a "+" or "~" inside
  upstream_version; pqcheck drops it (the runner above shows
  `161.0+build1` is Firefox 161.0) and leaves a "+really" version
  unparsed, so it is `unknown`.
- Snap: Snapcraft docs (https://snapcraft.io/docs/reference/development/yaml-schemas/the-snap-format/):
  "Every snap package contains a meta/snap.yaml file that holds the basic
  metadata for the snap." Not run on a machine with snaps.
- Windows registry, Chromium source (main, fetched 2026-12-03):
  `chrome/installer/util/google_update_constants.cc` line 9
  `kChromeUpgradeCode[] = L"{8A69D345-D564-463C-AFF1-A69D9E530F96}"`,
  line 16 `kRegPathClients[] = L"Software\\Google\\Update\\Clients"`,
  line 66 `kRegVersionField[] = L"pv"`;
  `chrome/installer/setup/install_worker.cc` line 175 writes it with
  `KEY_WOW64_32KEY` (so `WOW6432Node` under HKLM on 64-bit Windows);
  `chrome/chrome_elf/blocklist_constants.cc` lines 9-10 `\\BLBeacon`,
  `version`. Firefox `browser/installer/windows/nsis/shared.nsh` lines
  638-640: `Software\Mozilla\${BrandFullNameInternal}$3`,
  `"CurrentVersion" "${AppVersion}$3 (${ARCH} ${AB_CD})"`.
  Up to commit 29115f0 pqcheck ran
  `%SystemRoot%\System32\reg.exe query <key> /v <value>`; the program's
  location then came from an environment variable. From commit 8feb00d it
  reads the registry in-process with the standard library: go1.27.4
  `src/syscall/zsyscall_windows.go` exports `RegCloseKey` (line 300),
  `RegOpenKeyEx` (line 316) and `RegQueryValueEx` (line 332), the same lines
  in go1.26.0; `types_windows.go` defines `HKEY_CURRENT_USER`,
  `HKEY_LOCAL_MACHINE` (lines 1035-1036), `KEY_QUERY_VALUE = 1` (line 1042),
  `REG_SZ` (line 1059) and `ERROR_MORE_DATA Errno = 234` (line 26). Keys are
  opened with `KEY_QUERY_VALUE` only. No program runs on Windows and `go.mod`
  gains no direct dependency. This reader has not yet run on a Windows
  machine; CI now fails on Windows unless one browser version comes from it.
- Linux program paths, checked 2026-12-03. `golang:1.27` (Debian GNU/Linux
  13 trixie) and `ubuntu:latest` (Ubuntu 26.04.1 LTS): `command -v
  dpkg-query` prints `/usr/bin/dpkg-query` and `dpkg -S
  /usr/bin/dpkg-query` prints `dpkg: /usr/bin/dpkg-query`. `fedora:latest`
  (Fedora Linux 45): `rpm -qf /usr/bin/rpm` prints `rpm-6.1.0-1.fc45.aarch64`
  and `/usr/bin/rpm` is a regular file (`command -v rpm` prints
  `/usr/sbin/rpm`, which on that image resolves to the same directory).
  pqcheck runs only `/usr/bin/dpkg-query` and `/usr/bin/rpm`, skips each
  when the file is absent, and never looks a program up on PATH.

### Windows Schannel (read 2026-12-03)

- Microsoft Learn, "TLS Supported Groups in Windows 11, version 24H2 and
  later" (ms.date 2026-05-20,
  https://learn.microsoft.com/en-us/windows/win32/secauthn/tls-supported-groups-in-windows-11-24h2-and-later):
  "For Windows 11, versions 24H2 and later, the following groups are enabled
  and in this priority order by default …: curve25519, nistP256, nistP384".
  "The following groups are supported by the Microsoft Schannel Provider,
  but are not enabled by default: x25519_mlkem768, secp256r1_mlkem768,
  secp384r1_mlkem1024, mlkem512, mlkem768, mlkem1024". "NEW post-quantum
  ML-KEM groups are now available in the latest Windows Insider Preview
  builds … The minimum supported builds are 26100.8514 for Windows 11 24H2
  and 25H2, 28000.2173 for Windows 11 26H2, and 29550 for Windows Server
  2025." pqcheck does not audit Schannel; Chrome, Edge and Firefox use their
  own TLS code (BoringSSL, NSS), so this setting does not decide their
  result.

### Which config files ssh reads (checked 2026-12-03)

Sources: openssh-portable tag `V_10_0_P2`; PowerShell/openssh-portable
branch `latestw_all` at 0172cc6adb99d8b4324b8f0391b5b1fd6f39b2c6;
git-for-windows/msys2-runtime `main` at 2fa60dfed72f45387dbc5be45752a4a6f80642d1.

- The user config is `<pw_dir>/.ssh/config` with `pw = getpwuid(getuid())`
  (ssh.c line 716 and `process_config_files`, lines 579-583). `$HOME` plays
  no part. The system file (`_PATH_HOST_CONFIG_FILE`, `SSHDIR "/ssh_config"`)
  is read after it (line 587). With `-F`, only that file (lines 570-576).
- readconf.c `read_config_file_depth`: `fopen` failing returns 0 silently
  (line 2576), so a missing or unopenable file is not logged; an opened one
  is logged as `debug("Reading configuration data %.200s", filename)`
  (line 2589). The path is cut at 200 bytes.
- The release line comes in two forms (ssh.c, read at each tag):
  - `V_8_9_P1` line 1143, `V_9_2_P1` line 1156, `V_9_6_P1` and `V_9_9_P1`
    line 1205: `if (debug_flag) logit("%s, %s", SSH_RELEASE,
    SSH_OPENSSL_VERSION);`, printed without a prefix: `OpenSSH_…`.
  - `V_10_0_P1` and `V_10_0_P2` line 1210: `debug("%s, %s", SSH_RELEASE,
    SSH_OPENSSL_VERSION);`, printed as `debug1: OpenSSH_…`.
  - Tags between these were not read; pqcheck accepts either form.
  - PowerShell/openssh-portable `latestw_all` (0172cc6, version.h
    `SSH_WINDOWS_VERSION "OpenSSH_for_Windows_10.5"`) has the `debug()`
    form at ssh.c line 1193. The 9.5p2 client on the CI runner was built
    from an older branch that was not read.
- In V_10_0_P2 the line follows `log_init` (line 1203) and precedes the
  first `process_config_files` (line 1221). `-v` sets `options.log_level`
  before any file is read (lines 926-929), so a config `LogLevel` does not
  silence these lines.
- A leading `~/` in `Include` goes through `glob(..., GLOB_TILDE)`
  (readconf.c line 2109); a relative user `Include` is prefixed with
  `~/.ssh/` (line 2103). OpenSSH's own glob expands `~` with `$HOME`, then
  `getpwuid` (openbsd-compat/glob.c lines 397-401).
- Win32-OpenSSH: `pw_dir` is the registry value
  `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\<SID>`
  `ProfileImagePath`, expanded with `ExpandEnvironmentStringsW`, falling back
  to the Windows directory (contrib/win32/win32compat/pwd.c lines 267-281).
  `SSHDIR` is `"__PROGRAMDATA__\\ssh"` (contrib/win32/openssh/config.h.vs
  line 1728); the prefix is matched case-insensitively and replaced by the
  `ProgramData` environment variable (win32compat/misc.c line 976,
  w32fd.c line 232). Not seen on a Windows machine whether the debug line
  prints the placeholder or the resolved path; pqcheck maps both.
- Git for Windows' MSYS runtime has a home scheme `env` that takes `$HOME`,
  then `HOMEDRIVE`+`HOMEPATH`, then `USERPROFILE` (winsup/cygwin/uinfo.cc
  `fetch_home_env`, lines 937-976, and `NSS_SCHEME_ENV`, line 747). Which
  scheme Git for Windows' shipped `/etc/nsswitch.conf` selects was not read
  (the file was not found in git-for-windows/build-extra); the runner's
  copy says `db_home: env windows cygwin desc` (run 47147812867).

Observed on this Mac (OpenSSH_10.5p1) and in Docker `golang:1.27`
(OpenSSH_10.0p2 Debian-7+deb13u4), `ssh -v -o CanonicalizeHostname=no -G
pqcheck.invalid`:

- Both print the release line (the `ssh -V` text) first, as
  `debug1: OpenSSH_…`, then one
  `debug1: Reading configuration data <path>` per file opened. Mac: the user
  config, a file it includes, `/etc/ssh/ssh_config`,
  `/etc/ssh/ssh_config.d/100-macos.conf`, `/etc/ssh/crypto.conf` (a symlink
  to `crypto/apple.conf`; the link path is logged). Debian with no user
  config: `/etc/ssh/ssh_config` only.
- With `HOME=/tmp/other` or `HOME` unset, both still read the account's
  file (`/Users/<me>/.ssh/config`, `/root/.ssh/config`). On the Mac the user
  config's one `Include ~/…` line opened nothing with `HOME=/tmp/pqx`: `~`
  in `Include` follows `$HOME`.
- An `Include` inside a `Host` block that does not match is still opened and
  logged (`-F` test file, `Host nomatch` + `Include /tmp/pqx/inc`).
- `-v` changes one line of `-G` output, `loglevel INFO` to
  `loglevel DEBUG` (`diff` of both outputs); `kexalgorithms` is unchanged.
- Docker repro of the bd1f658 report, `scripts/account-home-repro.sh`:
  ea7ce05 gives `[protected]` for `HOME=/tmp/other` and `HOME` unset, as root
  and as a normal user; the fixed tree gives `[unknown]` in all four, and
  keeps `[unprotected]` for a classical user config and `[protected]` with
  none.
- Docker `buildpack-deps:bookworm-scm`, `ssh -V`: `OpenSSH_9.2p1
  Debian-2+deb12u10, OpenSSL 3.0.22 25 Aug 2026`. The first stderr line of
  `ssh -v -o CanonicalizeHostname=no -G pqcheck.invalid` is that text with
  no prefix; the next is `debug1: Reading configuration data
  /etc/ssh/ssh_config`. 5fc9d36 gives `[unknown]` for every case of
  `scripts/account-home-repro.sh` there (D and E wrong); ea7ce05 gives
  `[protected]` for B and C; 1d15fb2 passes all 14 cases in this image and
  in `golang:1.27`. 9.2p1 refuses a config naming `mlkem768x25519-sha256`
  even in a block that does not apply, so the script's probe block uses
  `sntrup761x25519-sha512@openssh.com`.
- Not checked: whether `sudo pqcheck audit` on macOS keeps the caller's
  `$HOME` (no sudo was run).

Homebrew: Formula/o/openssh.rb (homebrew-core
15295e0afdaedfa91f0e9cec6ed426c3f2ee0cae, openssh 10.6p2) configures
`--sysconfdir=#{etc}/ssh` (line 56), and `Formula#etc` is
`HOMEBREW_PREFIX/"etc"`, outside the Cellar (Homebrew/brew
d7171904e6325646c94791c131032103a5c548b0, Library/Homebrew/formula.rb
line 1454). `<prefix>/bin/ssh` links into the Cellar, so the old roots
(`EvalSymlinks` then `../etc/ssh`) missed `<prefix>/etc/ssh/ssh_config`.
Homebrew ssh is not installed on this Mac; not run.

### Go `os/user` (checked 2026-12-03, go1.27.4 and go1.26.0 sources)

- Without cgo on Linux, `lookup_unix.go` (build tag
  `((unix && !android) || …) && ((!cgo && !darwin) || osusergo)`) reads
  `/etc/passwd` only; NSS sources such as LDAP are not consulted.
  `LookupId` fails when the uid has no line.
- `Current` in that build (`lookup_stubs.go`) falls back to
  `os.UserHomeDir()`, that is `$HOME`, when the lookup fails (line 32).
  pqcheck therefore calls `LookupId`, which has no such fallback.
- On macOS `cgo_lookup_syscall.go` (`!osusergo && darwin`) calls libc
  `getpwuid_r` without cgo.
- On Windows `LookupId` reads the same `ProfileList\<SID>`
  `ProfileImagePath` (`findHomeDirInRegistry`, lookup_windows.go line 159),
  falling back to the profiles directory plus the user name
  (`getProfilesDirectory`). Go does not expand `REG_EXPAND_SZ`; pqcheck
  refuses a value containing `%`.

### Go `os.Lstat` and Windows junctions (checked 2026-12-03, go1.27.4 source)

- `$(go env GOROOT)/src/os/types_windows.go`, `fileStat.mode`: for a name
  surrogate reparse point (`IO_REPARSE_TAG_SYMLINK` or
  `IO_REPARSE_TAG_MOUNT_POINT`, a junction) it sets no `ModeDir`; for a
  mount point it adds `ModeIrregular` (the `default` case), for a symlink
  `ModeSymlink`. `fileStat.Mode` returns the pre-1.23 bits only with
  `GODEBUG=winsymlink=0`; `internal/godebugs/table.go` lists `winsymlink`
  as changed in Go 1.23, so with `go 1.26.0` in `go.mod` the new bits are
  the default. `$(go env GOROOT)/doc/godebug.md` line 378: "As of Go 1.23
  (`winsymlink=1`), mount points no longer have `os.ModeSymlink` set, and
  reparse points that are not symlinks, Unix sockets, or dedup files now
  always have `os.ModeIrregular` set"; at `winsymlink=0` "mount points are
  treated as symlinks". Either way `Mode().Type()` of a junction is not
  `ModeDir`, which `plainDir` (`internal/sshcheck/fixwrite.go`) refuses.
  `TestFixFakeJunctionTarget` (a real `mklink /J` junction) passed on the
  Windows runner in run 47161915989.

### CI runner, Windows (run 47147812867, 2026-12-03, commit 3c0effd)

Observed on that runner image only. From `gh run view 47147812867 --log`,
step "Windows ssh clients";
https://github.com/afsharid/pqcheck/actions/runs/47147812867.

- `C:\Windows\System32\OpenSSH\ssh.exe -V`: `OpenSSH_for_Windows_9.5p2,
  LibreSSL 3.8.2`. With `-v -o CanonicalizeHostname=no -G pqcheck.invalid`
  its release line is in the plain form (`OpenSSH_for_Windows_9.5p2, …`,
  no `debug1: `), and no `Reading configuration data` line follows: the
  runner has no config file it reads. `-Q kex` lists no hybrid; audit says
  `unprotected`.
- `C:\Program Files\Git\usr\bin\ssh.exe`: `debug1: OpenSSH_10.6p1, OpenSSL
  3.5.9 29 Sep 2026`, then `debug1: Reading configuration data
  /etc/ssh/ssh_config` (a POSIX path under Git's MSYS root); audit says
  `protected`.
- `C:\Program Files\Git\etc\nsswitch.conf`: `db_home: env windows cygwin
  desc`. In the pwsh step `HOME` is empty and
  `USERPROFILE=C:\Users\runneradmin`.
- How either client writes a *user* config path in that log was not seen:
  the runner has none. From this round the CI step "fix end to end
  (Windows, Git ssh)" prints it for Git's ssh with `HOME` set.

### The home ssh expands `~` with (checked 2026-12-03, V_10_0_P2)

- The default `UserKnownHostsFile` is `~/.ssh/known_hosts ~/.ssh/known_hosts2`
  (readconf.c lines 2893-2897, pathnames.h lines 75 and 77). ssh.c line 1556
  expands it with `tilde_expand_filename(..., getuid())`, and misc.c
  `tilde_expand` (line 1199) takes `getpwuid(uid)` (line 1239) and prefixes
  `pw->pw_dir` (line 1247). This is the same `pw_dir` the user config is
  read from (ssh.c line 579).
- So `ssh -F none -G <name>` (no config file read; with `-v` it logs no
  `Reading configuration data` line) prints the client's home in its
  `userknownhostsfile` line. Observed in Docker `golang:1.27` (OpenSSH_10.0p2)
  and `buildpack-deps:bookworm-scm` (OpenSSH_9.2p1): `/root/.ssh/known_hosts`
  for root with `HOME=/root`, `HOME=/tmp/other` and `HOME` unset, and with a
  user config setting `UserKnownHostsFile /x/y`; `/home/u/.ssh/known_hosts`
  for user `u` with `HOME=/tmp`. On this Mac (OpenSSH_10.5p1) the account's
  home with `HOME=/tmp` too.
- An `Include` restores the including file's Host/Match state afterwards
  (readconf.c line 2121 saves `*activep`, line 2144 restores it), so a line
  added after an `Include` belongs to the block it follows in that file.

### `fix` end to end (observed 2026-12-03)

- `scripts/fix-e2e.sh`, Docker `golang:1.27` (OpenSSH_10.0p2) and
  `buildpack-deps:bookworm-scm` (OpenSSH_9.2p1), normal user, `--network
  none`: an existing classical config, a CRLF one, one with `HOME=/tmp/other`,
  and none at all (classical default from a file in the container's
  `/etc/ssh/ssh_config.d`) each go audit `[unprotected]` → `fix` (no byte
  changed) → `fix --apply` exit 0 → `[protected]` → `fix --undo` exit 0 →
  `cmp` identical (or `.ssh` gone again); modes 640 kept, new `.ssh` 700 and
  config 600; `/etc/ssh` digests unchanged.
- OpenSSH_9.2p1 there lists `sntrup761x25519-sha512@openssh.com` and no
  `mlkem768x25519-sha256`, so the line it gets names sntrup only.
- Since `a412e07` the script also checks the first name of the written
  line: `mlkem768x25519-sha256` on OpenSSH_10.0p2 and
  `sntrup761x25519-sha512` on OpenSSH_9.2p1 in all four cases (exit 0, see
  "Hybrid order of fix"). The same script against the code before
  `a412e07` (`38ed322`) exits 1 on `golang:1.27`: it wrote
  `KexAlgorithms sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,mlkem768x25519-sha256,curve25519-sha256`.
- Round 2 (same images, OpenSSH_10.0p2 Debian-7+deb13u4 and
  OpenSSH_9.2p1 Debian-2+deb12u10): after `--apply`, appending
  `KexAlgorithms no-such-kex-pqcheck` makes `ssh -G x` exit 255 on both;
  `fix --undo` still finds `/home/u/.ssh/config` without ssh reading it,
  exits 1, prints "changed after pqcheck wrote it, so pqcheck leaves it
  alone; the backup is /home/u/.ssh/pqcheck-backup/config.<time>.bak", and
  the file is byte for byte as the user left it (`cmp`).

### Hybrid order of fix (checked 2026-12-03)

- `ssh -Q kex` lists names in the client's table order, not in a
  preference order. Docker, `--network none`, 2026-12-03:
  - `golang:1.27`, `OpenSSH_10.0p2 Debian-7+deb13u4`: `-Q kex` ends
    `… curve25519-sha256 curve25519-sha256@libssh.org sntrup761x25519-sha512
    sntrup761x25519-sha512@openssh.com mlkem768x25519-sha256`;
    `ssh -F none -o CanonicalizeHostname=no -G pqcheck.invalid` (exit 0)
    prints `kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,…`.
  - `buildpack-deps:bookworm-scm`, `OpenSSH_9.2p1 Debian-2+deb12u10`:
    `-Q kex` lists `sntrup761x25519-sha512` and
    `sntrup761x25519-sha512@openssh.com` and no ML-KEM name; the same
    `-F none -G` (exit 0) prints `kexalgorithms sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,…`.
  - On this Mac (OpenSSH_10.5p1, "SSH key exchange names" above) `-Q kex`
    lists `mlkem768nistp256-sha256` before `mlkem768x25519-sha256`, while
    `myproposal.h` at `V_10_5_P1` puts `mlkem768x25519-sha256` first and
    does not contain `mlkem768nistp256-sha256` ("OpenSSH history").
- Run 47155147454 (commit `0ea842d`, which ordered by `-Q kex` when the
  config's own order named no hybrid) shows the effect: on the macOS
  runner and with Git's ssh on Windows, `fix` wrote
  `KexAlgorithms mlkem768nistp256-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,mlkem768x25519-sha256,…`
  (test `TestFixRealSSHRoundTrip`, both job logs).
- So `fix` orders the hybrids by the built-in default of the first
  unprotected client (`-F none -G`, no config file read, no connection),
  then by the order of the Hybrid entries in `kexTable`:
  `mlkem768x25519-sha256`, `sntrup761x25519-sha512`,
  `sntrup761x25519-sha512@openssh.com` as in `myproposal.h` from
  `V_10_0_P1` to `V_10_6_P2` ("OpenSSH history"), then
  `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384`, which no
  OpenSSH default lists. The order of these last two is pqcheck's choice
  (OpenSSH implements the first since 10.5 and not the second), not a
  source.

### CI run 47155147454 (2026-12-03, commit 0ea842d)

https://github.com/afsharid/pqcheck/actions/runs/47155147454; logs from
`gh api repos/afsharid/pqcheck/actions/jobs/<job>/logs`.

- Windows (job 144427009589), `TestClientHomeRealSSH`, with `HOME` set to
  a `t.TempDir()` under `C:\Users\RUNNER~1\AppData\Local\Temp`:
  `C:\Program Files\Git\usr\bin\ssh.exe: clientHome "C:\\Program Files\\Git\\tmp\\TestClientHomeRealSSH3946918938\\001", <nil>; account "C:\\Users\\runneradmin"`.
  At `0ea842d` `localPath` joins Git's root only to a `/…` path that is
  not `/<drive>/…`, so Git's ssh printed
  `/tmp/TestClientHomeRealSSH3946918938/001/.ssh/known_hosts`: Git for
  Windows shows `%TEMP%` as `/tmp`, and its `userknownhostsfile` follows
  the `HOME` it was given. `C:\Program Files\Git\tmp\…` is a different
  directory; `9a13958` maps no `/tmp` path and uses a reported home only
  when it is a directory.
- Windows, `TestFixFakeForeignHome` failed (`fix_test.go:507: exit 0`): on
  Windows the home the client reports wins over the account database by
  design (`homeFor`); the test now expects that there.
- macOS (job 144427010371): `/usr/bin/ssh` is `OpenSSH_10.5p1, LibreSSL
  3.3.6` (audit `version`); `audit --json` gives `ssh.kex` `unprotected`,
  evidence `first preference: ecdh-sha2-nistp256; effective order:
  ecdh-sha2-nistp256,mlkem768x25519-sha256,sntrup761x25519-sha512,…`.
  The step "fix end to end (macOS runner home)" ended with exit 1 and no
  output: `audit` exits 1 when something is unprotected, and
  `v=$(audit | python3 …)` under `bash -e -o pipefail` stopped the step
  first. `scripts/ssh-verdict.sh` (commit `38ed322`) reads the exit code
  apart; run in Docker (`golang:1.27` plus python3, `--network none`,
  classical default from `/etc/ssh/ssh_config.d`) the step's script went
  `before: unprotected` → apply → `after apply: protected` → undo, exit 0.

### CI run 47161915989 (2026-12-03, commit 6316483)

https://github.com/afsharid/pqcheck/actions/runs/47161915989, all three
jobs green; Go `go1.26.0` on every runner (`setup-go` from `go.mod`).

- Windows (job 144451456603), step "Windows ssh clients":
  - `C:\Windows\System32\OpenSSH\ssh.exe -F none -o CanonicalizeHostname=no -G pqcheck.invalid: exit 0`,
    `kexalgorithms curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,…`
    (no hybrid), `userknownhostsfile C:\Users\runneradmin/.ssh/known_hosts C:\Users\runneradmin/.ssh/known_hosts2`.
  - `C:\Program Files\Git\usr\bin\ssh.exe … : exit 0`,
    `kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,…`,
    `userknownhostsfile /c/Users/runneradmin/.ssh/known_hosts /c/Users/runneradmin/.ssh/known_hosts2`.
- Windows, `go test`: `TestFixFakeJunctionTarget` PASS (a real `mklink /J`
  junction is refused); `TestPlainDir` PASS; `TestFixFakeSymlinkTarget`
  and `TestCoverSymlink` PASS without a skip, so `os.Symlink` works for
  the runner account (`symlinkOrSkip` did not skip).
  `TestClientHomeRealSSH`: Git's ssh with `HOME` under `%TEMP%` gives
  `clientHome "", ssh -F none -G: cannot map /tmp/TestClientHomeRealSSH989871535/001/.ssh/known_hosts`,
  as `9a13958` intends.
- Windows, step "fix end to end (Windows, Git ssh)", `HOME=D:/a/_temp/pqfix-home`
  exported in Git's bash, `pqcheck-ci.exe` run from that bash:
  `ssh user config: d:/a/_temp/pqfix-home/.ssh/config (path observed)`,
  before `unprotected`, apply, `after apply: protected (first preference:
  mlkem768x25519-sha256; …)`, undo, `cmp` equal: "Windows Git ssh round
  trip ok". At `6316483` `localPath` gives `d:/…` (lower-case letter,
  forward slashes) only for a logged `/d/…` path, so Git's ssh logged its
  user config as `/d/a/_temp/pqfix-home/.ssh/config`: it follows `HOME`
  when a Windows program (pqcheck) starts it. In the same step Git's ssh
  started directly from bash logged only `/etc/ssh/ssh_config` and gave
  `userknownhostsfile /c/Users/runneradmin/…`; why (a `D:/…` value in an
  MSYS parent's environment, not converted) was not checked.
- macOS (job 144451456362): "before: unprotected (first preference:
  ecdh-sha2-nistp256; …)", "after apply: protected (first preference:
  mlkem768x25519-sha256; …)", "macOS runner round trip ok"; target
  `/Users/runner/.ssh/config (path ssh -F none -G userknownhostsfile)`.

### CI run 47168635071, Windows job 144475595049 (2026-12-03, commit 01a04e9)

https://github.com/afsharid/pqcheck/actions/runs/47168635071/job/144475595049,
conclusion `success`; read from `gh api repos/afsharid/pqcheck/actions/jobs/144475595049/logs`.
The job checked out `ae752be`, GitHub's merge of `01a04e9` into `main`
(`ea7ce05`). Image `windows-2025-vs2026`, version `20261123.321.1`. Seen
on this image only.

- `TestFixFakeSystemRootHomeWindows` logged
  `system roots: ["C:\\Windows" "C:\\Windows" "C:\\ProgramData" "C:\\ProgramData" "C:\\Program Files" "C:\\Program Files (x86)" "C:\\Program Files" "C:\\Windows" "C:\\Program Files" "C:\\Program Files (x86)" "C:\\Program Files" "C:\\ProgramData"]`:
  twelve values, matching in order the seven environment variables and
  the five registry values of `systemroots_windows.go` at `01a04e9`, so
  all were present; ProfileList's `ProgramData` came back from
  `winreg.Path` (which expands `REG_EXPAND_SZ`) as `C:\ProgramData`.
- `TestFixFakeKeepsACLWindows` PASS. `icacls` on the config before
  `--apply` (with inheritance removed) listed `NT AUTHORITY\SYSTEM:(F)`,
  `BUILTIN\Administrators:(F)` and `runnervmop6rv\runneradmin:(M)`; the
  test compares the same output after `--apply` and after `--undo`, so the
  in-place write kept that ACL both ways. The temp path was
  `C:\Users\RUNNER~1\AppData\Local\Temp\…`.
- `TestFixFakeAppearsBeforeCreate` PASS: Go's `os.Link` failed because the
  name existed, so `--apply` did not write over a file that appeared.

### Go `filepath.EvalSymlinks` on Windows returns long names (checked 2026-12-03, go1.27.4 and go1.26.0 sources)

- `$(go env GOROOT)/src/path/filepath/symlink_windows.go`: `evalSymlinks`
  calls `walkSymlinks`, then `toNorm(newpath, normBase)`; `normBase` calls
  `syscall.FindFirstFile` and returns `data.FileName`.
  `src/syscall/types_windows.go` `Win32finddata` holds the long name in
  `FileName` and the 8.3 name in `AlternateFileName`. So a client home
  given as `C:\PROGRA~1` resolves to `C:\Program Files`, and `fix`'s home
  rule tests both names (`systemHome(home, rhome)`). The file is byte for
  byte the same in go1.26.0 (the `go.mod` version) and go1.27.4 (`diff`).
  `TestFixFakeShortNameSystemHomeWindows` exercises it on CI only; seen
  in job 144510817129 (below).

### CI run 47178480701, Windows job 144510817129 (2026-12-03, commit f231472)

https://github.com/afsharid/pqcheck/actions/runs/47178480701/job/144510817129,
conclusion `failure`; read from
`gh api --allow-escape-sequences repos/afsharid/pqcheck/actions/jobs/144510817129/logs`.
The job checked out `615b925`, GitHub's merge of `f231472` into `main`
(`ea7ce05`). Image `windows-2025-vs2026`, version `20261123.321.1`;
runner image provisioner `20261111.635`. The macOS and Linux jobs of the
run passed. Seen on this image only.

First passes on Windows (each was added at or before `f231472`):

- `TestFixFakeShortNameSystemHomeWindows` PASS, logging
  `short name C:\PROGRA~1 for C:\Program Files` and
  `refused: pqcheck does not write this file: the home C:\PROGRA~1 is in or under a Windows system directory and is not this account's profile`:
  the 8.3 name exists on this image and the home rule catches it.
- `TestFixFakeKeepsACLWindows` PASS; `icacls` before `--apply` listed
  `NT AUTHORITY\SYSTEM:(F)`, `BUILTIN\Administrators:(F)` and
  `runnervmop6rv\runneradmin:(M)`, the same three entries as job
  144475595049. In this run `writeInPlace` compared, with `os.SameFile`, a
  FileInfo from `os.Lstat` while its own read-write handle was open, and
  the write succeeded: Go's lazy identity open (access 0, share 0, below)
  did not fail with a sharing violation here.
- `TestFixFakeSystemRootHomeWindows` PASS: `C:\Windows\.ssh\config` was
  `not written: pqcheck does not write this file: the home C:\Windows is in or under a Windows system directory and is not this account's profile`.
- `TestFixFakeInPlaceFailures` PASS with its four subtests (`write fails,
  old bytes back`, `write fails, putting back fails`, `write fails, put
  back reads back wrong`, `close fails after the write`): the put-back and
  exit-code logic runs on Windows with failures injected through
  `inPlaceOps`, not with a real disk.

The three failures, all in `internal/sshcheck`:

- `TestFixFakeUndoRecordTargetElsewhere/dotdot_through_a_symlink`:
  `exit 0`, `restored from the backup of 20261203T120001.000000000Z`. A
  record target `<home>\work\..\.ssh\config`, with `work` a symlink to
  another directory, named the checked `<home>\.ssh\config` on Windows,
  so `--undo` restored it. The test expected the POSIX result.
- `TestSamePathDotDot`: `existing files: the same`. On Windows
  `samePath(<home>\work\..\x, <home>\x)` is true for existing files.
- `TestFixFakeSwapBeforeReplace/this_system/hard_link` and
  `/in_place/hard_link`: `written through the hard link:
  "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256\n" (exit 0)`.
  The config was replaced, right before the write, by a hard link to
  another file with the same bytes; `--apply` wrote into that other file.
  At `f231472` the kept identity came from `os.Lstat`, which on Windows
  does not hold the file's identity (next section). The symlink variants
  passed.

### Windows removes `..` as text (read 2026-12-03)

Microsoft, "File path formats on Windows systems",
https://learn.microsoft.com/en-us/dotnet/standard/io/file-path-formats
(page dated 2025-10-22, updated 2026-08-04; accessed 2026-12-03):

- "Almost all paths passed to Windows APIs are normalized." The steps,
  in order: identify the path, apply the current directory, canonicalize
  separators, "Evaluates relative directory components (`.` for the
  current directory and `..` for the parent directory)", trim characters.
- "For a double period, the current segment and the parent segment are
  removed, since the double period refers to the parent directory."
  "Parent directories are only removed if they aren't past the root of
  the path."
- "Unless the path starts exactly with `\\?\` (note the use of the
  canonical backslash), it is normalized."
- Trim characters: "If a segment ends in a single period, that period is
  removed. (A segment of a single or double period is normalized in the
  previous step. A segment of three or more periods isn't normalized and
  is actually a valid file/directory name.)" and "If the path doesn't end
  in a separator, all trailing periods and spaces (U+0020) are removed."
- Its section "Example: Ways to refer to the same file" lists
  `\\127.0.0.1\c$\temp\test-file.txt` and
  `\\LOCALHOST\c$\temp\test-file.txt` among the paths; the page does not
  otherwise describe local or administrative shares.

So on Windows `<home>\work\..\.ssh\config` is `<home>\.ssh\config` even
when `work` is a link, unlike POSIX. Job 144510817129 (above) shows it.

### Go `os.Lstat` on Windows does not hold a file's identity (checked 2026-12-03, go1.26.0 and go1.27.4 sources)

`src/os/stat_windows.go` and `src/os/types_windows.go` are byte for byte
the same in go1.26.0 (the `go.mod` version) and go1.27.4 (`cmp`); line
numbers are those of both.

- `stat_windows.go:34-48`: for a path that is not a reparse point,
  `os.Stat` and `os.Lstat` use `GetFileAttributesEx` and then
  `fs.saveInfoFromPath(name)` (line 45), which keeps only the path
  (`types_windows.go:340-351`).
- `types_windows.go:287-336` `loadFileId`: when the identity is needed,
  it opens the saved path then, with `syscall.CreateFile(pathp, 0, 0, nil,
  syscall.OPEN_EXISTING, attrs, 0)` (line 321), attrs
  `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT` (line 319).
- `types_windows.go:353-362` `sameFile` calls `loadFileId` on both sides
  and compares `vol`, `idxhi` and `idxlo`. So `os.SameFile(old, new)`
  with `old` from `os.Lstat` compares the file at the path now with
  itself.
- `File.Stat` goes to `statHandle` (`stat_windows.go:17-21`, 108), and
  `newFileStatFromGetFileInformationByHandle` (`types_windows.go:46`)
  sets `vol`, `idxhi` and `idxlo` from the open handle at once.
- `src/syscall/syscall_windows.go:395`: Go opens files with share mode
  `FILE_SHARE_READ | FILE_SHARE_WRITE`, without `FILE_SHARE_DELETE`, so a
  file Go holds open cannot be renamed over or removed.

Job 144510817129 (above) shows the effect: the two `hard_link` subtests
of `TestFixFakeSwapBeforeReplace` wrote through the swapped-in link.

### CI run 47184436284, Windows job 144532355144 (2026-12-03, commit 6dba58d)

https://github.com/afsharid/pqcheck/actions/runs/47184436284/job/144532355144,
conclusion `success`; read from
`gh api --allow-escape-sequences repos/afsharid/pqcheck/actions/jobs/144532355144/logs`.
The job checked out `2245a03`, GitHub's merge of `6dba58d` into `main`
(`ea7ce05`), and ran `go version go1.26.0 windows/amd64`. Image
`windows-2025-vs2026`, version `20261129.326.1` (not the `20261123.321.1`
of job 144510817129); runner image provisioner `20261111.635`. Seen on
this Windows Server 2025 image only, not on Windows 11.

All six packages `ok` (`internal/sshcheck` 19.062s); 251 `--- PASS`
lines, 0 `--- FAIL`, 9 `--- SKIP`.

- `TestFixFakeSwapBeforeReplace` and `TestFixFakeUndoSwapBeforeReplace`
  PASS with all four subtests each (`this_system/symlink`,
  `this_system/hard_link`, `in_place/symlink`, `in_place/hard_link`):
  with the identity from `pinFile`, `--apply` and `--undo` refused a
  config that was replaced by a hard link (or a symlink) to another file
  with the same bytes, and left that file alone. The hard-link subtests
  failed at `f231472` (job 144510817129). The swap is made by the test
  hook `beforeReplace` right before the replacement, not by a concurrent
  process.
- `TestPinFile` PASS: a symlink put in place between `pinFile`'s
  `os.Lstat` and its open (through the `pinOpen` hook) is refused.
- `TestFixFakeUndoRecordTargetElsewhere/dotdot_through_a_symlink` and
  `TestSamePathDotDot` PASS with their Windows expectations: `..` is
  removed as text (see "Windows removes `..` as text").
- `TestWriteRefusesModeZero`, `TestSystemTreeKnownLimits`,
  `TestFixFakeUndoIgnoresUnprefixedRecord` and
  `TestFixFakeFailedTempLeftNoted` PASS.
- Skipped on Windows, so not shown there: `TestFakePATHProgramsNeverRun`,
  `TestFindClientsDedupesAndKeepsOrder`, `TestFixFakeModes`,
  `TestFixRealSSHRoundTrip/C:\Windows\System32\OpenSSH\ssh.exe`,
  `TestFixRealSSHNamedHost/C:\Windows\System32\OpenSSH\ssh.exe`,
  `TestFixFakeLooseBackupDir`, `TestFixFakeUndoChecksDirsFirst`,
  `TestFixFakeUndoUnlistableBackupDir`, `TestPrescanUnreadableFile`.

### ssh and `/dev/null` (observed 2026-12-03, Docker `--network none`)

Run as a new user `u` with `chmod 700 ~/.ssh`, in `golang:1.27`
(`OpenSSH_10.0p2 Debian-7+deb13u4`) and `buildpack-deps:bookworm-scm`
(`OpenSSH_9.2p1 Debian-2+deb12u10`), same results in both:

- `ssh -F /dev/null -G h` exits 0 and prints the built-in
  `kexalgorithms` line: OpenSSH reads the null device as an empty file.
- `~/.ssh/config` a symlink to `/dev/null`: `ssh -G h` exits 255 with
  `Bad owner or permissions on /home/u/.ssh/config`.
- `~/.ssh/config` (mode 600) holding `Include /dev/null`: `ssh -G h`
  exits 255 with `Bad owner or permissions on /dev/null`.

OpenSSH checks owner and mode (no group or other write bit) on the user
config and on every included file; `/dev/null` is mode 0666, so only the
`-F` and system-config cases read it. pqcheck reads the null device as an
empty file on unix in every case (`openConfig`,
`internal/sshcheck/coverage.go`), and takes the verdict from `ssh -G`, so
a client that refuses the file gives `unknown`. A device counts as the null
device only when `os.SameFile` shows it is `os.DevNull`, before and after
the open; `/dev/zero` and FIFOs stay refused (`devnull_unix_test.go`,
`fifo_unix_test.go`).

### A home path with a space (observed 2026-12-03, Docker `--network none`)

A user made with `useradd -m -d "/home/a b" ab`, in `golang:1.27`
(`OpenSSH_10.0p2`) and `buildpack-deps:bookworm-scm` (`OpenSSH_9.2p1`):
`ssh -F none -o CanonicalizeHostname=no -G pqcheck.invalid` prints

```
userknownhostsfile /home/a b/.ssh/known_hosts /home/a b/.ssh/known_hosts2
```

unquoted, so splitting the value on white space cuts the home at the
space. CI run 47161915989 (above) shows the Windows forms
`C:\Users\runneradmin/.ssh/known_hosts C:\Users\runneradmin/.ssh/known_hosts2`
(Win32-OpenSSH) and `/c/Users/…` (Git's ssh). `clientHome` takes the value
as `A A2` when it has that form, as one path when it has no space or tab,
and refuses anything else (`defaultKnownHosts`,
`internal/sshcheck/userconfig.go`). With the Linux test binary run as that
user, `TestClientHomeRealSSH` logged
`/usr/bin/ssh: clientHome "/home/a b", <nil>; account "/home/a b"` and
passed on both images. A Windows home with a space was not seen on a real
runner; `TestDefaultKnownHosts` checks the string form only.

`verify` (review 1, item 8; round U, U1): `ssh -G` prints each
known_hosts list on one line, a space before every path and no quoting
(`dump_cfg_strarray_oneline`,
[readconf.c L3604-L3614](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/readconf.c#L3604-L3614)
and [L3769-L3770](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/readconf.c#L3769-L3770) at V_10_2_P1). A path
with a space therefore cannot be told from two paths: `"/a b/k"` and
`/a b/k` print alike. A relative path is opened as it is, so relative to
ssh's working directory: `ssh.c` only expands `~` and `%` tokens in
`UserKnownHostsFile`
([ssh.c L1583-L1594](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/ssh.c#L1583-L1594)), and every listed file
goes to `load_hostkeys`
([sshconnect.c L1013-L1016](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/sshconnect.c#L1013-L1016)), which calls
`fopen(path, "r")` and skips a file it cannot open
([hostfile.c L286-L296](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/hostfile.c#L286-L296)). The default lists
are `~/.ssh/known_hosts ~/.ssh/known_hosts2` and
`<SSHDIR>/ssh_known_hosts <SSHDIR>/ssh_known_hosts2`
([readconf.c L2911-L2931](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/readconf.c#L2911-L2931); `pathnames.h`
L29-L31 and L80-L82). Observed 2026-12-04 with `OpenSSH_10.0p2` in
Docker `golang:1.27` (`--network none`): `UserKnownHostsFile "/x/a  b/k"
/m rel` and `GlobalKnownHostsFile` with a tab in a quoted path print as
`userknownhostsfile /x/a  b/k /m rel` and `globalknownhostsfile /g<TAB>t/ssh_known_hosts`
(`od -c`): the run of spaces and the tab are printed as they are.

Observed 2026-12-04 with `OpenSSH_9.2p1` in Docker
`buildpack-deps:bookworm-scm` (`--network none`), for a user whose home is
`/home/Jane Doe`: `ssh -F none -G t` prints

```
globalknownhostsfile /etc/ssh/ssh_known_hosts /etc/ssh/ssh_known_hosts2
userknownhostsfile /home/Jane Doe/.ssh/known_hosts /home/Jane Doe/.ssh/known_hosts2
```

and a config holding
`UserKnownHostsFile "/home/Jane Doe/.ssh/known_hosts" /home/Jane Doe/.ssh/known_hosts2`
prints the same `userknownhostsfile` line byte for byte, though ssh then
reads `/home/Jane Doe/.ssh/known_hosts`, `/home/Jane` and the relative
`Doe/.ssh/known_hosts2`. `UserKnownHostsFile /tmp/kh "/tmp/d/a /revoked"`
prints `userknownhostsfile /tmp/kh /tmp/d/a /revoked`. The printed value
alone therefore cannot tell the default pair from a config line that
imitates it, nor one path with a space from two paths.

pqcheck's rule (round W, W2; `knownHostsFiles` and `knownHostsEntry`,
`internal/sshcheck/verify.go`; the scan in `scanner.file`,
`internal/sshcheck/client.go`), for the user and the global list apart:

- Proven default. `Resolve`'s scan reads every config file ssh reads (the
  roots, their `Include` files and any file `cover` finds in `ssh -v`).
  When no line in them has a normalized form starting with
  `userknownhostsfile` (`globalknownhostsfile`), with the normalization of
  `scanner.line` (every quote and backslash deleted, lowercased, leading
  space, tab, CR and `=` trimmed; a `#` line does not count; any line in
  any `Host` or `Match` block or `Include` file counts), and pqcheck
  passes no such option itself, the printed value is OpenSSH's built-in
  default. If it is then exactly `P P2` with the last element of `P`
  `known_hosts` (`ssh_known_hosts`), the files are `P` and `P2`; nothing
  is `Lstat`ed to guess. Without the scan (`skipPrescan`) there is no
  proof.
- Otherwise the value is split at each single space. Every part must start
  a path (`~`, `/`; on Windows also a drive path, `\`, `__PROGRAMDATA__`)
  and map to an absolute path, there must be at most 64 parts, and every
  join of two or more adjacent parts must `Lstat` as not existing. A join
  that exists, that `Lstat` fails on with another error, or that cannot
  be mapped makes the result `unknown` before any connection, as does a
  part that does not start a path. The parts are then the files.
- In both cases a file that is not there is skipped, as ssh skips it, and
  one that is there must be a regular file pqcheck can open; otherwise
  `unknown`. A relative path is never opened, read or `Lstat`ed. White
  space other than one space between parts, `~user` and a path pqcheck
  cannot map make the result `unknown`.
- Cost: a path with a space set in a config file is `unknown` even when it
  is one existing file, since `"<d>/a b/known_hosts"` prints as `<d>/a` and
  `b/known_hosts` do. On Windows the join of two drive paths holds a `:`
  inside a name; `Lstat` is expected to fail on it with an error other
  than not-found, which makes an explicit list of two or more drive paths
  `unknown` (not run on a Windows runner).
- Limit: the scan sees config files only. An `-o UserKnownHostsFile=...`
  that a wrapper adds itself (the program given with `--ssh`, or one found
  on `PATH`) is not seen; if it imitates the default pair, pqcheck takes
  the pair.
- Before round W, a part that did not start a path was joined to the one
  before it, a joined path that existed was read when no shorter join
  existed (round V, V6), and a missing one counted as missing as the
  default second file (round U, U1). That read the config-set cases above
  as `protected`.
- A `%` anywhere in either value makes the result `unknown` before any
  connection (round W, W1; before, an entry with a `%` was skipped, so a
  revoking `<d>/100%/revoked` beside the server's `<kh>` gave `protected`).
  Observed 2026-12-04, Docker `--network none`, in
  `buildpack-deps:bookworm-scm` (`OpenSSH_9.2p1`) and `golang:1.27`
  (`OpenSSH_10.0p2`): with the config `Host t`,
  `  GlobalKnownHostsFile /tmp/kh /tmp/%h.kh /tmp/d/100%%/r` and
  `  UserKnownHostsFile /tmp/kh /tmp/%h.kh /tmp/d/100%%/r`,
  `ssh -F c -G t` prints

  ```
  globalknownhostsfile /tmp/kh /tmp/%h.kh /tmp/d/100%%/r
  userknownhostsfile /tmp/kh /tmp/t.kh /tmp/d/100%/r
  ```

  and on 9.2 `UserKnownHostsFile /tmp/kh "/tmp/d/100%%/revoked"` prints
  `userknownhostsfile /tmp/kh /tmp/d/100%/revoked`. The user list is
  printed with its tokens expanded and `%%` as one `%`, the global list as
  written, so a printed `%` is a literal one in a path ssh reads or a token
  pqcheck cannot expand. How ssh treats a `%` in `GlobalKnownHostsFile`
  when it connects was not observed; pqcheck does not depend on it.
- OpenSSH accepts `none` in `UserKnownHostsFile` and `GlobalKnownHostsFile`
  only alone: "Allow \"none\" only in first position", an error otherwise
  ([readconf.c L1472-L1479 at V_10_2_P1](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/readconf.c#L1472-L1479)).
  A `none` part beside another part in `ssh -G` output is therefore part
  of a path with a space, and the result is `unknown` (round S, S2).
- A file name may end in a CR outside Windows, and `ssh -G` prints it as
  it is (round X, X1). Observed 2026-12-04, Docker `--network none`, in
  `buildpack-deps:bookworm-scm` (`OpenSSH_9.2p1`) and `golang:1.27`
  (`OpenSSH_10.0p2`), the server a one-connection x/crypto SSH server run
  as `ProxyCommand` on stdin and stdout: with
  `UserKnownHostsFile /tmp/kh "/tmp/rev<CR>"`, `ssh -G` ends the line
  `/tmp/rev\r\n` (`od -c`); with the server's key in `/tmp/kh` and an
  `@revoked` line for it in `/tmp/rev<CR>`, ssh prints
  `WARNING: REVOKED HOST KEY DETECTED!` and `Host key verification failed.`,
  and with that file removed it goes on to authentication. pqcheck removes
  the CR of a CRLF line only on Windows, where ssh ends its lines so; a CR
  elsewhere stays in the value and is white space other than one space, so
  the result is `unknown` before any connection (`rawValue`,
  `internal/sshcheck/client.go`). Before round X the CR was removed on
  every system, `/tmp/rev` was skipped as missing and the result was
  `protected`.
- A CR at the end of a config file name: ssh ends every line it logs on
  stderr with `\r\n` on every system, and a file name that ends in a CR is
  logged with that CR before its own (round Y, Y7). Observed 2026-12-04,
  Docker `--network none`, in `buildpack-deps:bookworm-scm`
  (`OpenSSH_9.2p1`) and `golang:1.27` (`OpenSSH_10.0p2`): with config files
  `<dir>/cfg` (`Port 2222`) and `<dir>/cfg<CR>` (`Port 2223`),
  `ssh -v -G -F <file> h` logs `debug1: Reading configuration data
  <dir>/cfg\r\n` and `... <dir>/cfg\r\r\n` (`od -c`), and `ssh -G` prints
  `port 2222` and `port 2223`. macOS `/usr/bin/ssh` (`OpenSSH_10.5p1`) logs
  `debug1: Reading configuration data /dev/null\r\n` for `-F /dev/null`.
  pqcheck removes exactly one CR at the end of a logged line outside
  Windows and every CR on Windows, whose file names hold none
  (`parseReadReport`, `internal/sshcheck/coverage.go`). Before round Y every
  CR was removed on every system, and `<dir>/cfg` was looked up for
  `<dir>/cfg<CR>`.
- `ssh -G` prints a `~` in `GlobalKnownHostsFile` unexpanded, and ssh
  expands it when it connects with the account's home directory, not
  `$HOME` (round X, X2). Observed 2026-12-04 in the same two images and
  with the same server, as root (`pw_dir` `/root`) with `HOME=/tmp/other`:
  `GlobalKnownHostsFile /tmp/kh ~/.ssh/revoked` prints
  `globalknownhostsfile /tmp/kh ~/.ssh/revoked`; with an `@revoked` line
  for the server's key in `/root/.ssh/revoked` only, ssh prints
  `WARNING: REVOKED HOST KEY DETECTED!`; with it in
  `/tmp/other/.ssh/revoked` only, ssh goes on to authentication. With
  `-F none` and the same `HOME`, ssh prints
  `userknownhostsfile /root/.ssh/known_hosts /root/.ssh/known_hosts2`.
  pqcheck expands a leading `~` or `~/` in either list with
  `lookupAccountHome` only and is `unknown` before any connection when
  that lookup fails (`knownHostsPath`, `internal/sshcheck/verify.go`).
  Before round X it used `os.UserHomeDir` (`$HOME`), looked under
  `/tmp/other`, skipped the missing file and gave `protected`. On Windows
  `lookupAccountHome` reads the profile directory; which home Git for
  Windows' ssh expands `~` to in the global list was not observed.

With the default pair and no `known_hosts2`, a home with a space therefore
reads `known_hosts` and goes on; with neither file there is no known_hosts
file, pqcheck connects and the result is `unknown`. Checked by
`TestDefaultKnownHostsPair` (Linux, macOS and Windows forms, simulated
GOOS), the loopback tests in `internal/sshcheck/knownhostspath_test.go`
and, through `Resolve` with a fake ssh, in
`internal/sshcheck/knownhostslist_test.go`; not observed with a real
client connecting from a home with a space. (Superseded 2026-12-05:
pqcheck reads no known_hosts list at all now, and a home with a space
changes nothing in `verify ssh`; see "verify ssh checks the key exchange
only". `TestDefaultKnownHostsPair` stays — the default pair is still how
`fix` learns the home ssh expands `~` to.)

### verify ssh checks the key exchange only (2026-12-05, review 1)

`verify ssh` no longer reads any known_hosts file, runs no
`KnownHostsCommand`, honours no `HostKeyAlias`, `RevokedHostKeys`,
`CheckHostIP`, `RequiredRSASize`, `CASignatureAlgorithms` or
`VerifyHostKeyDNS`, and checks no host key authenticity or certificate.
In x/crypto's `handshake.go` (`t.client`, golang.org/x/crypto@v0.59.0
L835-L847) `ParsePublicKey` and `verifyHostKeySignature` run before
`HostKeyCallback`, so the server's signature over the exchange hash is
verified; pqcheck's callback then returns `errStop` before `NEWKEYS` and
user authentication, never checking whether the offered key belongs to
the server meant. Every finding's `HostIdentity` field /
`identity:` line says the host identity was not checked. `protected`
means only that the negotiated key exchange is hybrid under the client's
`KexAlgorithms` order. It is `unknown` before any connection when the
resolved config sets `proxyjump`/`proxycommand`, `bindaddress` or
`bindinterface` (not `none`), or the `ssh -G` host name or port is not
one pqcheck would dial itself.

Once the dial succeeds the evidence names where it went: `VerifyClient`
reads the connection's `RemoteAddr` and records `connected to ip:port` in
`Evidence` — `negotiated <kex>; connected to <ip>:<port>` when an
exchange completed. The literal is held to the canonical
`netip.AddrPortFrom` form: a canonical decimal port, no unspecified
address (a 4-in-6 mapping of one counts), and a zone that prints as
itself under `report.Escape`, so a Windows IPv6 FriendlyName zone of
spaces and parentheses stays while a control or bidirectional character
does not. A connection whose remote address is not such a literal
`ip:port` (a `net.Pipe`, say) ends `unknown`: without an observed address
the evidence rule lets nothing claim `protected` or `unprotected`. And
when the `ssh -G` host name is not an IP address, `Detail` adds "the
host name was resolved with pqcheck's resolver; ssh may reach another
address": the name was resolved by whichever resolver the pqcheck binary
uses, not by the system resolver ssh follows, and the verdict does not
change.

The name rule (`badHostName`, `internal/sshcheck/verify.go`): a canonical
dotted IPv4 address, a bare IPv6 address with a zone of
`[A-Za-z0-9._-]`, or an ASCII DNS name of 1–63-byte labels of
`[A-Za-z0-9_-]` that do not start or end with `-`, at most one trailing
dot, and a last label that is not all digits and does not start with
`0x`. The last rule refuses the inet_aton forms — `0177.0.0.1`, `127.1`,
`2130706433`, `0x7f000001` and `127.0.0.1.` — that C `inet_aton` reads
as `127.0.0.1`/`177.0.0.1` while Go's dialer refuses them and asks DNS
(RFC 3986 §3.2.2); under a search domain or wildcard DNS that could
connect a different machine and report it protected. Note that `ssh -G`
normalizes those names itself before pqcheck sees them: measured
2026-12-05 on `OpenSSH_10.5p1, LibreSSL 3.3.6` (this Mac),
`HostName 0177.0.0.1` prints `hostname 177.0.0.1`, and `2130706433` and
`0x7f000001` print `hostname 127.0.0.1`, while `foo:2222`,
`*.example.com`, `user@host`, `a..b`, `/tmp/sock`, `-bad.example.com`
and `bad-.example.com` print verbatim — the rule covers `VerifyClient`
as an API and the odd forms -G does pass through. One more divergence in
what a name resolves to: ssh's `getaddrinfo` follows the system
resolver, and which resolver pqcheck uses depends on the platform and
the build (`$GOROOT/src/net/conf.go` at go1.27.4, and `go doc net`). On
Linux and the BSDs a `CGO_ENABLED=0` or `netgo` build uses Go's pure-Go
resolver — `/etc/resolv.conf`, `/etc/hosts` and, by default, files then
DNS; where nsswitch.conf exists it follows the `files`/`dns` order
listed there (`conf.go` lines 374-478; on OpenBSD also `resolv.conf`'s
`lookup` and `ASR_CONFIG`, lines 159, 300-346), never the system's
nsswitch plugins or mDNS. A Unix cgo build still prefers that pure-Go
resolver for an ordinary name, and turns to the libc resolver — which
sees what ssh sees — when nsswitch.conf fails to load with an error
other than `ErrNotExist` (lines 365-369); lists an `mdns*` source and
the name ends `.local` or `/etc/mdns.allow` exists (lines 408-436);
lists `myhostname` and the name is localhost, `_gateway`, `_outbound` or
the local host name (lines 397-407 — an ordinary remote name stays
pure-Go); lists a source Go does not know (NIS, LDAP, `resolve`,
others) or puts non-standard criteria on a `files` or `dns` source;
when `LOCALDOMAIN` (even empty), `RES_OPTIONS` or `HOSTALIASES` is set
in the environment (lines 151-155); when resolv.conf fails to load with
an error other than `ErrNotExist` or `ErrPermission` (lines 287-290) or
holds an option Go does not know; or when the name holds `\` or `%`.
macOS and Windows are the other way:
their "cgo" resolver needs no cgo — Darwin always provides the routines,
through syscalls rather than cgo itself, and Windows' resolver never
used cgo — so even a `CGO_ENABLED=0` pqcheck uses the system resolver
there; only the `netgo` build tag or `GODEBUG=netdns=go` forces the Go
resolver. Which binary the user runs decides what the host name resolves
to, and the check cannot tell them apart.

Second round (same day): three more rules hold the section's claims.
"Skipped" means a name the client prefers that did not reach the sent
KEXINIT before the negotiated name — read off `conn.sent`, not off what
pqcheck believes it can run: `SetDefaults` drops names without a
`kexAlgoMap` entry, and under `GODEBUG=fips140=on` drops
`curve25519-sha256` outright (the module notes above). The eleven
`ssh -G` keys pqcheck reads once — `hostname`, `port`, `kexalgorithms`,
`hostkeyalgorithms`, `addressfamily`, `gssapikeyexchange`,
`bindaddress`, `bindinterface`, `proxyjump`, `proxycommand`,
`controlpath` — must each appear once, and `proxyjump` with
`proxycommand` never together: `dump_client_config` in `readconf.c`
prints `proxyjump` when `jump_host` is set and `proxycommand` else.
A repeat, or both proxy keys, is refused in `Resolve` (so `audit`
reports `unknown`) and ends `VerifyClient` before any dial; the
`userknownhostsfile` line is refused likewise when it appears twice.
Measured on `OpenSSH_10.5p1` (this Mac, 2026-12-05): `ssh -G` expands
`${VAR}` inside an `IdentityAgent` value, so one environment variable
can inject whole `key value` lines — that is the injection the repeat
rule closes (`TestDupKeysRealSSH`). And a set `controlpath` — any value
but `none`, taken untrimmed, the path itself never opened or stat'ed —
turns a hybrid result `unknown`, because with a ControlMaster session
open ssh reuses that connection and runs no new key exchange (close it
with `ssh -O exit <host>`); a classical result stays `unprotected`.

The real-ssh comparison measures the key exchange now, not known_hosts:
`TestKEXRealSSH` (`internal/sshcheck/realssh_test.go`) runs each client
through the same `-F` config pqcheck's `ssh -G` ran on and requires the
`debug1: kex: algorithm:` line of `ssh -v` to be the algorithm pqcheck's
evidence names, byte for byte. The sections below this one that describe
pqcheck reading, parsing or applying known_hosts — "A home path with a
space" (last paragraph), "Host key sources pqcheck does not read",
"POSIX known_hosts paths on Windows" (`knownHostsPath`, deleted; the
config scan's `localPath` stays), "Host key order", "Upper case in
known_hosts", "known_hosts line format", "the name known_hosts is
searched for", "`ssh-keygen -F` is not the lookup" and "An unexpanded
`~` on Windows" — record the removed layer; their OpenSSH and x/crypto
observations still stand.

### Host key sources pqcheck does not read (read and observed 2026-12-04)

> Superseded 2026-12-05: `verify ssh` checks no host key at all now (see
> "verify ssh checks the key exchange only"). Only the `bindaddress` and
> `bindinterface` rows still hold — a set value is `unknown` before any
> connection — and `gssapikeyexchange yes` still makes a hybrid result
> `unknown`; the rest is not even resolved any more.

`hostKeyMatchLimits` (`internal/sshcheck/verify.go`, `unreadHostKeySources`
before round Y) lists the `ssh -G` settings that let ssh refuse, or record
another, host key from a source pqcheck does not read, check more than
the host name entry, or connect from another address. With one set (the
predicate column) a key that known_hosts matches leaves the result
`unknown`, never `protected`; a classical result stays `unprotected`.
pqcheck never runs a command from them and prints no value.

| `ssh -G` key | Set when | Source | pqcheck's note |
|---|---|---|---|
| `revokedhostkeys` | not empty, not `none` | "Keys listed in this file will be refused for host authentication" ([ssh_config.5 L1846-L1848 at V_10_2_P1](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/ssh_config.5#L1846-L1848)) | `RevokedHostKeys is set; pqcheck does not read it` |
| `knownhostscommand` | not empty, not `none` | "a command to use to obtain a list of host keys, in addition to those listed in UserKnownHostsFile and GlobalKnownHostsFile … in identical format to the usual files" ([ssh_config.5 L1338-L1349](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/ssh_config.5#L1338-L1349)) | `KnownHostsCommand is set; pqcheck does not run it` |
| `gssapikeyexchange` | `yes` | Debian's GSSAPI patch: "Specifies whether key exchange based on GSSAPI may be used. … When using GSSAPI key exchange the server need not have a host key" ([Debian bookworm ssh_config(5)](https://manpages.debian.org/bookworm/openssh-client/ssh_config.5.en.html)); its `gss-*` methods are not in `kexalgorithms` | `GSSAPIKeyExchange is yes; ssh may then run a GSSAPI key exchange, which pqcheck does not` |
| `checkhostip` | `yes` | "ssh(1) will additionally check the host IP address in the known_hosts file" ([ssh_config.5 at d01efaa](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/ssh_config.5), `CheckHostIP`) | `CheckHostIP is yes; ssh then also checks the server's address in known_hosts, and pqcheck does not` |
| `bindaddress` | not empty, not `none` | "Use the specified address on the local machine as the source address of the connection" (same page, `BindAddress`) | `BindAddress is set; ssh connects from that address and pqcheck does not` |
| `bindinterface` | not empty, not `none` | "Use the address of the specified interface on the local machine as the source address of the connection" (same page, `BindInterface`) | `BindInterface is set; ssh connects from that interface and pqcheck does not` |

Observed 2026-12-04, Docker `--network none`, in
`buildpack-deps:bookworm-scm` (`OpenSSH_9.2p1`) and `golang:1.27`
(`OpenSSH_10.0p2`), the server a one-connection x/crypto SSH server run
as `ProxyCommand`, its key in `UserKnownHostsFile /tmp/kh`: with
`KnownHostsCommand /bin/cat /tmp/rev` and an `@revoked` line for the key in
`/tmp/rev`, `ssh -G` prints `knownhostscommand /bin/cat /tmp/rev` and ssh
prints `WARNING: REVOKED HOST KEY DETECTED!` and
`Host key verification failed.`; without the setting `ssh -G` prints no
`knownhostscommand` line and ssh goes on to authentication. Before round X
(X3) pqcheck ignored `knownhostscommand` and gave `protected`.

`ssh -G` lines observed 2026-12-04 with the setup of "Host key order"
below, the same in `buildpack-deps:bookworm-scm` (`OpenSSH_9.2p1
Debian-2+deb12u10`) and `golang:1.27` (`OpenSSH_10.0p2 Debian-7+deb13u4`):
`ssh -G -F none t` prints `checkhostip no` and `gssapikeyexchange no` and
no `bindaddress` or `bindinterface` line; with `CheckHostIP yes`,
`BindAddress 127.0.0.1` and `BindInterface lo` it prints `checkhostip
yes`, `bindaddress 127.0.0.1` and `bindinterface lo`; with
`GSSAPIKeyExchange yes` it prints `gssapikeyexchange yes`. Both are Debian
builds; a client without the GSSAPI patch prints no `gssapikeyexchange`
line, which pqcheck reads as not set.

Unverified: whether a differing or revoked address entry makes ssh refuse
a key the host name entry matches with `CheckHostIP yes` (which also runs
`KnownHostsCommand` once more, L1355-L1360 above) was not observed; the
row makes the result `unknown` either way.

### POSIX known_hosts paths on Windows (2026-12-04)

> Superseded 2026-12-05: `verify ssh` reads no known_hosts file now (see "verify ssh checks the key exchange only"); this section records the removed layer.



Git for Windows' ssh prints paths in POSIX form, and a root path is not
always `<root>\<path>` under its install directory:

- `/etc/ssh`: the CI runner's `C:\Program Files\Git\usr\bin\ssh.exe`
  logged `Reading configuration data /etc/ssh/ssh_config`, a line ssh
  prints only after it opened the file ("CI runner, Windows (run
  47147812867)" above). That this is `<root>\etc\ssh\ssh_config` is
  inferred from Git for Windows' layout; the directory was not listed.
- `/tmp` is the user's `%TEMP%`, not `<root>\tmp` (CI run 47155147454,
  above).

From round X (X6), `knownHostsPath` maps a known_hosts path through the
MSYS root only when it is a clean path below `/etc/ssh/` (no `.` or `..`
element, no empty element, no backslash). Any other root POSIX path that
is not a drive (`/c/...`) is `unknown` before connecting. The config
scan's mapping (`localPath`) is unchanged. Which other directories Git
for Windows mounts was not read; see "Unverified".

From round Z (Z3), a drive path (`/c/...`) is mapped, by `knownHostsPath`
and by the config scan's `localPath`, only when it has no backslash and
`path.Clean` leaves it as it is. Before, `/c/../lib/revoked` was mapped
to `c:/../lib/revoked`, which Windows takes for an absolute path; when
that file was missing it was skipped. A known_hosts path of that form is
now `unknown` before connecting, and a config file ssh logs in that form
leaves the scan without evidence. What Git for Windows' ssh itself makes
of such a path was not observed.

### Host key order (read and observed 2026-12-04)

> Superseded 2026-12-05: `verify ssh` reads no known_hosts file now (see "verify ssh checks the key exchange only"); this section records the removed layer.



Source, OpenSSH at commit d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3
(`sshconnect2.c`):

- `ssh_kex2` sets `use_known_hosts_order` only when
  `options.hostkeyalgorithms` is NULL (not set) or starts with `-` or `+`
  ([L230-L250](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/sshconnect2.c#L230-L250)).
  A `^` prefix and a plain list do not reorder.
- `order_hostkeyalgs` loads the keys of the user and global known_hosts
  files and of `KnownHostsCommand`. When a plain key of the type of the
  first algorithm is there, the list is used "verbatim"; otherwise the
  algorithms whose plain key type is known go first, and with an
  `@cert-authority` marker every certificate algorithm too, each group in
  its order
  ([L120-L214](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/sshconnect2.c#L120-L214)).

Observed in Docker `--network none`, `buildpack-deps:bookworm-scm`
(`OpenSSH_9.2p1 Debian-2+deb12u10`) and `golang:1.27`
(`OpenSSH_10.0p2 Debian-7+deb13u4`), same results in both. The server is
a one-connection x/crypto SSH server with an ed25519 and an ECDSA P-256
host key, run as `ProxyCommand`; ssh ran with `BatchMode=yes`,
`StrictHostKeyChecking=yes`, `PasswordAuthentication=no`, `GlobalKnownHostsFile
/dev/null`. "Accepted" means ssh went on to authentication
(`Permission denied (password).`); "refused" means it printed
`Host key verification failed.`.

| known_hosts holds | `HostKeyAlgorithms` | ssh |
|---|---|---|
| ed25519 | not set | accepted |
| ed25519 | `ecdsa-sha2-nistp256,ssh-ed25519` | refused |
| ed25519 | `+ssh-rsa` | accepted |
| ed25519 | `-ssh-rsa` | accepted |
| ed25519 | `^ecdsa-sha2-nistp256` | refused |
| ECDSA | `ssh-ed25519,ecdsa-sha2-nistp256` | refused |
| ECDSA | not set | accepted |

`ssh -G -F none t` prints, in both:
`hostkeyalgorithms ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp521-cert-v01@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256`.
With `HostKeyAlgorithms ^ecdsa-sha2-nistp256` it prints that name first,
then the default without it.

golang.org/x/crypto v0.59.0 (go.mod), listed with go1.27.4, offers these host key
algorithms (`ssh.SupportedAlgorithms().HostKeys` and
`InsecureAlgorithms().HostKeys`): the RSA SHA-2, ECDSA, ed25519 and ML-DSA
names and their certificates, and `ssh-rsa` with its certificate; no
`sk-` name.

From round Y (Y1), `verify ssh` reorders only with evidence that
`HostKeyAlgorithms` is OpenSSH's default (`Client.hkaProven`: the config
scan ran, no scanned line starts with `hostkeyalgorithms` after
normalizing, and pqcheck passed no such option); then it applies the
verbatim rule and the known-types-first rule above, without the
`@cert-authority` rule. Without that evidence it offers the client's
order as it is. A name it cannot offer that the server lists and that
comes before the negotiated one in that order, or whose key type
known_hosts holds, makes a hybrid result `unknown`.

### `AddressFamily` (read and observed 2026-12-04)

ssh_config(5): "Specifies which address family to use when connecting.
Valid arguments are any (the default), inet (use IPv4 only), or inet6 (use
IPv6 only)" ([ssh_config.5 at d01efaa](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/ssh_config.5)).
Observed with the setup of "Host key order" above, in both images:
`ssh -G -F none t` prints `addressfamily any`, and with
`AddressFamily inet` in the config it prints `addressfamily inet`.

From round Y (Y2), `verify ssh` dials `tcp` for an absent value or `any`,
`tcp4` for `inet` and `tcp6` for `inet6`; any other value is `unknown`
before connecting. Which address of a name with several ssh tries first,
compared with Go's dialer, is under "Unverified".

### Upper case in known_hosts (read and observed 2026-12-04)

> Superseded 2026-12-05: `verify ssh` reads no known_hosts file now (see "verify ssh checks the key exchange only"); this section records the removed layer.



Source, OpenSSH at commit d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3:
`ssh.c` lowercases the host unless it is an address
([L1255-L1257](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/ssh.c#L1255-L1257))
and always lowercases `HostKeyAlias`
([L1387-L1388](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/ssh.c#L1387-L1388));
`ssh_login` lowercases the host it then uses
([sshconnect.c L1603-L1605](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/sshconnect.c#L1603-L1605));
`match_hostname` calls `match_pattern_list` with `dolower` set, which
lowercases each pattern ([match.c L122-L170](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/match.c#L122-L170)).
golang.org/x/crypto v0.59.0 `knownhosts` matches the host name as given,
case-sensitively (`hostKeyDB.checkAddr`, read in the module source).

Observed with the setup of "Host key order" above (known_hosts holds the
ed25519 key), the same in 9.2p1 and 10.0p2:

| config | known_hosts host field | ssh |
|---|---|---|
| (none), `ssh t` | `*,!T` | `No ED25519 host key is known for t`, refused |
| (none), `ssh T` | `*,!T` | the same |
| (none), `ssh t` and `ssh T` | `T` | accepted |
| `HostName Example.Test` | `*,!example.test` | `No ED25519 host key is known for example.test`, refused |
| `HostName Example.Test` | `example.test` | accepted |
| `HostKeyAlias MyAlias` | `*,!myalias` | `No ED25519 host key is known for myalias`, refused |
| `HostKeyAlias MyAlias` | `myalias` or `MyAlias` | accepted |

`ssh -G` prints `hostname example.test` and `hostkeyalias myalias` for
these configs.

From round Y (Y3), `verify ssh` looks the host name and `HostKeyAlias` up
with A to Z lowercased, and a known_hosts file it reads whose unhashed host
field (the first field, or the one after a `@` marker) holds A to Z is
`unknown` before connecting, the message naming the file and line.

From round Z (E1), the host field is found as OpenSSH and x/crypto find
it: split on ASCII space and tab only. OpenSSH at the commit above skips
leading spaces and tabs and ends the host field at the first space or tab
([hostfile.c L819-L840](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/hostfile.c#L819-L840));
golang.org/x/crypto v0.59.0 `knownhosts` trims `" \t"` and splits on
`"\t "` (`trimSpace`, `nextWord`, read in the module source). A no-break
space, vertical tab, form feed or CR inside the host field therefore does
not end it, and pqcheck's upper-case check looks at the whole field. That
real ssh refuses `[*]:P,!a<byte>b,![LocalHost]:P` for these four bytes
was observed by the reviewer (10.0p2, `--network none`), not re-run here.
Only spaces and tabs are skipped at the start of a line, too:
[hostfile.c L819-L821](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/hostfile.c#L819-L821)
skips `' '` and `'\t'` before it tests for `#`, x/crypto's
`trimSpace` trims `" \t"` only, and Go's `bufio.ScanLines`, which
`knownhosts` reads with, drops only a CR at the end of a line (`dropCR`,
read in the Go 1.27 source). A line that starts with a CR and goes on
with `#` or `|1|` is therefore a host line to both, and pqcheck no longer
skips it as a comment or a hashed name (round Z, E1b). That real ssh
refuses `\r#,![LocalHost]:P,[*]:P`, ` \r#,…` and `\r|1|x,…` and accepts
`\r#,[*]:P` was observed by the reviewer (10.0p2, `--network none`), not
re-run here.

A NUL byte (round N1). OpenSSH at the commit above reads each line with
`getline` and then walks it as a C string, so a NUL ends the line for it:
the host field loop stops at `'\0'` and a line with no key after it is
"truncated" and skipped
([hostfile.c L804-L845](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/hostfile.c#L804-L845)).
x/crypto v0.59.0 `knownhosts` works on Go byte slices and reads past a
NUL. Observed here, `golang:1.27` (`OpenSSH_10.0p2 Debian-7+deb13u4`),
`--network none`, the server on a `ProxyCommand` pipe, `ssh -F <cfg> -o
BatchMode=yes -o StrictHostKeyChecking=yes t true` with `UserKnownHostsFile
<kh>`, `GlobalKnownHostsFile /dev/null`, line 1 `# comment` (a "Permission
denied" line means the host key was accepted):

| known_hosts line 2 | ssh |
|---|---|
| `*,t <key>` | `Permission denied (password)`, accepted |
| `*,x<NUL>y <key>` | `No ED25519 host key is known for t …`, `Host key verification failed`, refused |
| `* <key> note<NUL>x` | `Permission denied (password)`, accepted |
| `<NUL>* <key>` | `No ED25519 host key is known for t …`, refused |

From round N1, a NUL byte anywhere in a known_hosts file `verify ssh`
reads makes the result `unknown` before connecting, the evidence naming
the file and the line of the first NUL. A NUL only in a comment, which ssh
accepts, is `unknown` too: the cost of not modelling where ssh stops.
From round K1 both checks are part of "known_hosts line format" below.

### known_hosts line format (read and observed 2026-12-04)

> Superseded 2026-12-05: `verify ssh` reads no known_hosts file now (see "verify ssh checks the key exchange only"); this section records the removed layer.



From round K1, `verify ssh` uses a known_hosts file only when every line
has the form below; one line in any other form makes the result `unknown`
before connecting, the evidence naming the file, the line and the reason
(`khBadLine` in `internal/sshcheck/knownhostsformat.go`, which replaces the
NUL and upper-case checks above). pqcheck reads each file once, checks
those bytes and passes `knownhosts.New` private copies of them in a new
temporary directory, removed after parsing, because `knownhosts.New` takes
file names only (golang.org/x/crypto v0.59.0 `ssh/knownhosts/knownhosts.go` (read in the module source), `New` L444-L463). Each form is one OpenSSH
(commit d01efaa, as above) and x/crypto read the same way, or one where
x/crypto finds a subset of the lines OpenSSH finds for the host.

Sources for each rule:

| rule | OpenSSH | x/crypto v0.59.0 |
|---|---|---|
| Lines end at LF, or at CRLF; a final line without LF is read. | `getline`, then the LF is cut ([hostfile.c L804-L806](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/hostfile.c#L804-L806)); the CR stays inside the last word, where `b64_pton` or the comment ignores it — Win32-OpenSSH writes its own entries CRLF-terminated and reads them back (measured, CI run 47455607102) | `bufio.Scanner` with `ScanLines`, which drops a CR before LF (`Read` L403-L434) |
| No byte 0x00-0x1F or 0x7F, comments included, except the CR of a CRLF end. | A NUL ends the C string ([hostfile.c L804-L845](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/hostfile.c#L804-L845)); `sshkey_read` ends fields at space or tab only ([sshkey.c L1303](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/sshkey.c#L1303), [sshkey.c L1320](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/sshkey.c#L1320)) and `b64_pton` skips other white space, so VT/FF/CR inside a key are read differently from Go | `trimSpace` trims `" \t"` (L576-L578), `nextWord` splits on `"\t "` (L184-L191), `base64.StdEncoding` skips CR and LF |
| Empty line, or `#` at byte 0: skipped. | [hostfile.c L819-L829](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/hostfile.c#L819-L829) | `Read` L414-L416 |
| An indented line is refused. | Leading space/tab skipped ([hostfile.c L819-L821](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/hostfile.c#L819-L821)) | `trimSpace` (L576-L578); the same, but refused to keep one form |
| Fields separated by exactly one 0x20. | Host field ends at space or tab ([hostfile.c L838-L848](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/hostfile.c#L838-L848)); a marker ends at the first space, else tab, in the whole line, so `@cert-authority<TAB>h<SP>k` ends it at the space ([hostfile.c L181-L213](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/hostfile.c#L181-L213)) | `nextWord` (L184-L191) |
| Marker exactly `@cert-authority` or `@revoked`. | `check_markers` [hostfile.c L181-L213](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/hostfile.c#L181-L213) | `parseLine` L193-L205 |
| Key type: `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, `ssh-rsa` (`khKeyTypes`). Rule: no key type pqcheck cannot offer in a handshake stays on the list (`TestKnownHostsKeyTypesOfferable` ties the table to it); `sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`, `ssh-dss`, ML-DSA (`ssh-mldsa-*@golang.org`, Go-only names) and certificate types are refused. | `sshkey_read` [sshkey.c L1288-L1359](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/sshkey.c#L1288-L1359) | `parseLine` L215-L230 with `ssh.ParsePublicKey` (`keys.go` `parsePubKey` L76-L97); offerable = `common.go` `supportedHostKeyAlgos` L163-L175 + `insecureHostKeyAlgos` L197-L199 (+ `init` L255) with pqcheck `verify.go` `offerable`/`plainKeyType` |
| Key: canonical standard base64 (decode, re-encode, equal); parses; its type equals the key type field; and it re-encodes to the same bytes (`bytes.Equal(key.Marshal(), raw)`), so an mpint with leading zero bytes is refused. | `sshkey_read` | `parseLine` L215-L230; x/crypto accepts the padded mpint on parse (`parseRSA`, `keys.go`) and drops it on `Marshal` |
| What follows the key after a space is a comment. | `sshkey_read` reads one word ([sshkey.c L1320](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/sshkey.c#L1320)) | `parseLine` keeps one word (L215) |
| Hashed host field: the whole field starts with `\|` and is `\|1\|` + 28 base64 digits (20 bytes) + `\|` + 28 digits (20 bytes), canonical. | `match_maybe_hashed` compares the whole field to the canonical `host_hash` output ([hostfile.c L768-L785](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/hostfile.c#L768-L785), [hostfile.c L116-L150](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/hostfile.c#L116-L150), `extract_salt` [hostfile.c L69-L113](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/hostfile.c#L69-L113)) | `decodeHash` (L512-L531) decodes with `base64.StdEncoding`, which skips CR and accepts non-zero unused bits, then compares HMACs |
| Plain host field: a comma list with no empty entry and no `!`. | `match_pattern_list` ([match.c L122-L172](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/match.c#L122-L172)): negation returns -1 for the whole list | `newHostnameMatcher` (L272-L309) skips empty entries; its negation and wildcard rules differ from OpenSSH's (reviewer's M2) |
| No upper case in a plain host field. | `match_hostname` lowercases patterns ([match.c L194](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/match.c#L194)) | case-sensitive |
| Each pattern at most 255 bytes. | A pattern of 1023 bytes or more makes the list match nothing ([match.c L147-L149](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/match.c#L147-L149)) | no limit |
| A pattern is `[a-z0-9._*?-]+`, a bare IPv6 address (`[0-9a-f:.]`, no zone, no wildcard), or `[X]:P` with X one of those and P decimal 1-65535, no leading zero, not 22. A `:` outside brackets is refused unless the pattern is an IPv6 address. | ssh looks up `host` for port 22 and `[host]:port` otherwise; a pattern is a glob over that string (`match_pattern` [match.c L57-L113](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/match.c#L57-L113)) | `newHostnameMatcher`: `[` → `net.SplitHostPort`; otherwise `SplitHostPort`, falling back to port 22 (L291-L302), so `host:2222` names port 2222 to x/crypto and a literal string to ssh; `[host]:22` matches in x/crypto and never in ssh |
| Wildcards: at most two `*` a pattern, and never `**` next to each other, in a bare pattern and in the host part of a bracketed one. | `*` matches any run, also empty (`match_pattern`) | `wildcardMatch` (L78-L107) is a backtracking glob: at every `*` it retries the rest against every suffix of the name, so its cost grows with the star count and the name's length (measured below); a final `*` does not match an empty rest, so x/crypto matches a subset; a bare pattern matches port 22 only (`hostPattern.match` L109-L111) while ssh's glob may also match `[host]:port`, a subset again |
| Line at most 4096 bytes. | no limit | `bufio.Scanner` fails on a line over 64 KiB |

A sk- key would fail the table even if an algorithm for it could be
offered. OpenSSH reads a sk key's application field into a C string
(`sshkey_deserialize_sk`, [sshkey.c L1968-L1975](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/sshkey.c#L1968-L1975)),
so the application it hashes when it verifies a signature ends at the
first NUL. x/crypto keeps the whole length-prefixed field in a Go string
(`parseSKEd25519`, `keys.go` L936-L955, `application` used at L984). A
certificate signed over the application `"ssh:\x00x"` verifies for
x/crypto and not for OpenSSH, which answers `invalid certificate
signing key` (measured in `TestKnownHostsAgainstRealSSH`, below).

`@revoked` is global in x/crypto and per host in OpenSSH; x/crypto
revokes more, which errs towards not `protected`. A plain key is kept in
`db.revoked` keyed by its blob (`parseLine` L239-L247) and `check`
answers `RevokedError` for it (L352-L355); a certificate's key or
signature key is refused through `IsRevoked` (L171-L179, used by
`CertChecker.CheckHostKey`).

Bounds on the match cost: the name known_hosts is searched for is at most
253 bytes (a DNS name's bound, RFC 1035), and the known_hosts files
together are at most 8 KiB (`khMaxName`, `khMaxFile`; each file is
bounded by the same number). A name outside the accepted form, more
bytes in all, or a name that does not come back unchanged from the
`host:port` form the matcher parses, is `unknown` before connecting —
the form rule is under "the name known_hosts is searched for" below —
and the match itself answers `unknown` when it outlives the verifier's
time limit (`khCall`). Measured on the macOS host
(`TestKnownHostsMatchWorstCase`, 2026-12-05): a 7,842-byte file of
255-byte `*a*a…b` patterns (the split that backtracks most), 15 a line,
against a 253-byte name — 81 ms and 60 ms for the two calls the
verifier makes, and 1.36 s and 1.34 s under `go test -race`, against
the default 10 s limit. The bound stood at 128 KiB until 2026-12-05:
the same file then took 22.4 s a call under `-race`, past the test's
8 s bound, and 5.78 s over the two calls on the `windows-latest` CI
runner without it (run 47456540781).

Measured: the hashed form `ssh-keygen -H` writes. In `golang:1.27`
(`OpenSSH_10.0p2 Debian-7+deb13u4`) and `buildpack-deps:bookworm-scm`
(`OpenSSH_9.2p1 Debian-2+deb12u10`), `--network none`:

```
ssh-keygen -q -t ed25519 -N "" -f k
printf "[localhost]:2222 %s\n" "$(cut -d" " -f1,2 k.pub)" > kh
ssh-keygen -H -f kh                      # exit 0
cut -d" " -f1 kh | awk -F"|" '{print NF, $2, length($3), length($4)}'
# 4 1 28 28   (both images)
ssh-keygen -F "[localhost]:2222" -f kh   # exit 0
```

Measured: `TestKnownHostsAgainstRealSSH` (`internal/sshcheck/knownhostsrealssh_test.go`)
gives 69 files to the real client and to pqcheck: the 36 files of
`TestVerifyKnownHostsFormatRefused` (reviewer's K1, the 28 files the probe
on 4de1f97 flagged, upper case and leading CR), two NUL files and one
leading-CR file, the two sk CA files (applications `"ssh:\x00x"` and
`"ssh:"`), eleven files looked up under a `HostKeyAlias` whose form only
one reader accepts (`[myalias]` plain and hashed, `[localhost]`, `[::1]`,
`myalias.`, `my alias`, `*`, `0:0:0:0:0:0:0:1`, `my%alias`,
`fe80::1%lo0`, `*.example.com` — the name reaches ssh in a quoted line of
a temporary config file, because `-o HostKeyAlias=my alias` does not
parse and a `*` in the argument can be globbed by a Windows shell), and
17 guard files, three of them names (`MYALIAS`, `LOCALHOST`, `::1`).
"Refused" counts a run the server saw a connection from but no
authentication request; a run with no connection at all fails the test.
The `@revoked` guard counts among the refused files, so 17 guard files
leave 16 controls both sides accept. Run on 2026-12-05, `--network none`, the test binary built with
`go test -c`:

| client | ssh refused | pqcheck `protected` among them | controls accepted by both | `@revoked` control | sk CA `"ssh:\x00x"` | sk CA `"ssh:"` |
|---|---|---|---|---|---|---|
| `OpenSSH_10.0p2 Debian-7+deb13u4` (`golang:1.27`) | 47 | 0 | 16 of 16 | refused by both | refused; pqcheck `unknown` | accepted; pqcheck `unknown` |
| `OpenSSH_9.2p1 Debian-2+deb12u10` (`buildpack-deps:bookworm-scm`) | 47 | 0 | 16 of 16 | refused by both | refused; pqcheck `unknown` | accepted; pqcheck `unknown` |
| `OpenSSH_10.5p1, LibreSSL 3.3.6` (macOS host, temporary files only) | 47 | 0 | 16 of 16 | refused by both | refused; pqcheck `unknown` | accepted; pqcheck `unknown` |
| `OpenSSH_10.2p1 Ubuntu-2ubuntu3.8` (`ubuntu-latest`, CI run 47456540781) | 37 | 0 | 13 of 13 | refused by both | refused; pqcheck `unknown` | accepted; pqcheck `unknown` |
| `OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2` (`C:\Windows\System32\OpenSSH\ssh.exe`, `windows-latest`, CI run 47456540781) | 37 | 0 | 13 of 13 | refused by both | refused; pqcheck `unknown` | accepted; pqcheck `unknown` |
| `OpenSSH_10.6p1` (`C:\Program Files\Git\usr\bin\ssh.exe`, `windows-latest`, CI run 47456540781) | 37 | 0 | 13 of 13 | refused by both | refused; pqcheck `unknown` | accepted; pqcheck `unknown` |

(The three CI rows ran before the eleven name files and three guard
names were added, so they count 37 refused files out of 55; the Windows
clients' verdicts on the new name files are unverified until the next CI
run.)

All non-control files are `unknown` with no connection. ssh accepts six
of them (one upper-case file with an earlier matching line, the two NUL
files, the lower-case leading-CR file, the sk CA with application
`"ssh:"` and the `HostKeyAlias` `*.example.com` — a literal `*` matches a
`*` pattern): the cost of the rule. The comparison covers
ed25519 host keys and an ed25519 CA, IPv4, and ports other than 22; the
other key types and IPv6 patterns rest on the sources above, not on a
run.

### the name known_hosts is searched for (written 2026-12-05)

> Superseded 2026-12-05: `verify ssh` reads no known_hosts file now (see "verify ssh checks the key exchange only"); this section records the removed layer.



`verify ssh` searches known_hosts for the `ssh -G` `hostname`, or for
`HostKeyAlias` when the config sets one, both lowercased with A to Z as
OpenSSH lowercases them (`ssh.c` lowercases the host unless it is an
address,
[L1255-L1257](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/ssh.c#L1255-L1257),
and always lowercases `HostKeyAlias`,
[L1387-L1388](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/ssh.c#L1387-L1388);
`ssh_login` lowercases the host it then uses,
[sshconnect.c L1603-L1605](https://github.com/openssh/openssh-portable/blob/d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3/sshconnect.c#L1603-L1605)).
OpenSSH looks the name up literally in `hostkeys_foreach`/`match_hostname`
(hostfile.c, match.c); x/crypto reads it back from a `host:port` string
(`knownhosts.go` `Normalize` on the `host:port` text, `check`,
`IsHostAuthority`), and `certs.go` `CheckHostKey` matches certificate
principals the same way.

pqcheck looks a name up only in the form both readers accept, so a name
that could match for one and not the other never connects:

- The port is a decimal number 1-65535 written without a leading zero:
  `"0"`, `"022"`, `"65536"` and `"ssh"` are `unknown` before any
  connection.
- The name is 1 to 253 bytes of `[a-z0-9._-]` that does not end in
  `"."`, or a bare lower-case IPv6 address in the canonical form
  `netip.ParseAddr` writes back: `::1` is accepted; `[::1]`,
  `fe80::1%lo0` and `0:0:0:0:0:0:0:1` are not. The trailing dot is
  refused because OpenSSH looks `myalias.` up literally — `myalias
  <key>` never matches while DNS resolves the name to the same machine.
  The host name is checked even when `HostKeyAlias` is the name looked
  up, because it is still the name that gets dialed.
- The name must come back from the `host:port` string the matcher parses
  unchanged: `net.SplitHostPort` strips one bracket pair, so
  `HostKeyAlias [myalias]` reads as `myalias` to x/crypto while OpenSSH
  looks `[myalias]` up literally. The accepted form admits no brackets;
  the round-trip check stays as defence in depth.

Measured with `TestKnownHostsAgainstRealSSH` on 2026-12-05: ssh refuses
ten of the eleven name files (all but `*.example.com`) and pqcheck is
`unknown` on all eleven without connecting; the three guard names are
accepted and `protected` by both, identically under `OpenSSH_9.2p1`,
`OpenSSH_10.0p2` and `OpenSSH_10.5p1`.

Measured: `TestKnownHostsRealSSHWrites` (same file) lets the client write
the entry itself into an empty `UserKnownHostsFile` with
`StrictHostKeyChecking=accept-new`, against the test's server on
127.0.0.1, with the comparison's isolation options. Run on 2026-12-04,
`--network none` for the two images, the test binary built with
`go test -c`, and on 2026-12-05 in CI run 47455607102 for the Windows
clients. Each client wrote one line, the rule accepted it and pqcheck
said `protected` with the file; Win32-OpenSSH ended its line with CRLF
(the reason the line format accepts CRLF, table above):

| client | `HashKnownHosts=no` | `HashKnownHosts=yes` |
|---|---|---|
| `OpenSSH_10.0p2 Debian-7+deb13u4` (`golang:1.27`) | `[127.0.0.1]:44057 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEpu…l1Ob\n` | `\|1\|jtEvsMtg9iZz6YmBu5l1cPKbvu0=\|ZxQr4zowkND+GqMXpxn4iGF3gAM= ssh-ed25519 AAAA…l1Ob\n` |
| `OpenSSH_9.2p1 Debian-2+deb12u10` (`buildpack-deps:bookworm-scm`) | `[127.0.0.1]:43653 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMnC…uXU\n` | `\|1\|k5RcEEqdiEJwr1I5SMSikY+vQtk=\|W8BStH6i5UKnr1/5Ox4VbMC1HTc= ssh-ed25519 AAAA…uXU\n` |
| `OpenSSH_10.5p1, LibreSSL 3.3.6` (macOS host, temporary files only) | `[127.0.0.1]:55213 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOOM…X/f5\n` | `\|1\|D3b9EymvltlnybKCx6vcytD1YL4=\|7rxCw9kNMY9zCzyKrYEuFm9kB7k= ssh-ed25519 AAAA…X/f5\n` |
| `OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2` (System32, CI 47455607102) | `[127.0.0.1]:52934 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILuDE+QFfNgAsWG3bj3utUcQ3OnT5OZGaaWe8Gls5N3z\r\n` | `\|1\|cqE/x6ZL7DCbFxOEx4QozmCLXLY=\|MXlDGDAJkRRbqHRnEdA5xB+1NrI= ssh-ed25519 AAAA…5N3z\r\n` |
| `OpenSSH_10.6p1, OpenSSL 3.5.9` (Git for Windows, same run) | `[127.0.0.1]:52934 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ55Na8oSdqhUsA5eLJQm+C6T+1mwflWllYqsTAyGPeZ\n` | `\|1\|BsnaCbcx4XHO6gYygwwg4M1C9Pg=\|IJb+paHV9VutztaIdIki5EAS33k= ssh-ed25519 AAAA…GPeZ\n` |

The keys are the test server's, made fresh for each run; `…` shortens
them here. Win32-OpenSSH ran the whole comparison only after `ProgramData`
was kept in the test's stripped environment: without it every call,
`-V` and a bare one included, exits 255 with empty output in ~17 ms
(measured by the ladder's bisect in CI run 47455200226; the variable is
in `sshEnv`'s keep list now).

### `ssh-keygen -F` is not the lookup (measured 2026-12-05)

> Superseded 2026-12-05: `verify ssh` reads no known_hosts file now (see "verify ssh checks the key exchange only"); this section records the removed layer.



`ssh-keygen -F name -f file` answers "which lines match this name", and
the verifier's contract is the other question: "is every line of this
file a form both parsers read the same" — one line in any other form is
`unknown` before connecting. `-F` prints only the lines that match the
name; it reports nothing about the rest, so the line-by-line check stays
in Go either way, and `-F` would add a process start and a second
parser's quirks on top of it. What it would add on the matching side is
also smaller than it looks, measured in `golang:1.27` (`OpenSSH_10.0p2
Debian-7+deb13u4`) and `buildpack-deps:bookworm-scm` (`OpenSSH_9.2p1
Debian-2+deb12u10`), `--network none`, both images the same:

| run | exit | out |
|---|---|---|
| `-F "[LOCALHOST]:2222" -f kh`, `kh` = `[localhost]:2222 <key>` | 0 | `# Host [LOCALHOST]:2222 found: line 1` + the line — it lowercases the query |
| `-F localhost -f kh` (same file) | 1 | nothing — a `[host]:port` entry wants the bracketed query |
| `-F "localhost:2222" -f kh` | 1 | nothing — `host:port` without brackets is not the form |
| `-F "[localhost]:2222" -f kh3`, `kh3` = `@revoked localhost <key>` | 1 | nothing — the same entry ssh refuses on any port |
| `-F localhost -f kh3` | 0 | `… found: line 1 REVOKED` |
| `-F localhost -f khca`, `khca` = `@cert-authority localhost <key>` | 0 | `… found: line 1 CA` |
| `-F x.example -f kh4`, `kh4` = `x.example !!!not-a-key!!!` | 1 | nothing — it parses the key field enough to skip an unparseable line |
| `-F "[localhost]:2222" -f kh2 -f kh` (kh2 has `localhost <key>`) | 0 | found — only the last `-f` is read |
| `-F "[localhost]:2222" -f kh -f kh2` | 1 | nothing — only the last `-f` is read |
| `-F x -f fifo` on an empty FIFO | 124 | `timeout 5` killed it — it blocks on a pipe the way `knownhosts.New` did before `regfile` |
| `-F localhost -f kh` on a `ssh-keygen -H` hashed file | 0 | found — hashed entries are searched too |

So: the query is lowercased (the review brief suspected otherwise; the
run says it is), a name on a non-22 port needs the bracketed form, and a
`@revoked` line for the plain name is invisible to the bracketed query,
so a revoked plain key would be missed for every host on a port other
than 22 — the exact refusal ssh applies. Two known_hosts files need two
runs since only the last `-f` counts. The key blob still has to be
compared and the cert chain still walked in Go, and the exit status and
`# Host … found` output are not a documented interface. On Windows the
same claims are unmeasured — `ssh-keygen -F` there is Unverified.

### An unexpanded `~` on Windows (2026-12-04)

> Superseded 2026-12-05: `verify ssh` reads no known_hosts file now (see "verify ssh checks the key exchange only"); this section records the removed layer.



`ssh -G` prints `GlobalKnownHostsFile` with `~` unexpanded ("Host key
sources pqcheck does not read", above), and the user list too when an
older client prints it so. On Windows the home ssh expands it with is not
one pqcheck can look up with certainty: in CI run 47161915989 Git for
Windows' ssh, started from Git's bash with `HOME=D:/a/…`, expanded `~` to
`/c/Users/runneradmin` (see "CI run 47161915989" above and "Unverified"),
and Win32-OpenSSH has its own lookup, not read. From round Y (Y6), with
`scanGOOS` `windows`, a known_hosts path `~` or `~/…` is `unknown` before
connecting; POSIX is unchanged. The user list Win32-OpenSSH and Git's ssh
print by default is already expanded (`C:\Users\runneradmin/.ssh/…`,
`/c/Users/runneradmin/.ssh/…`, above), so the rule touches only a value a
config sets with `~`.

### OpenSSL (read and observed 2026-12-03)

Sources:

- OpenSSL 3.5 release notes,
  https://openssl-library.org/news/openssl-3.5-notes/: OpenSSL 3.5.0,
  released 8 Apr 2025, adds "Support for PQC algorithms (ML-KEM, ML-DSA
  and SLH-DSA)", and its default TLS keyshares are X25519MLKEM768 and
  X25519.
- openssl-list(1), https://docs.openssl.org/3.5/man1/openssl-list/:
  "-kem-algorithms: Display a list of key encapsulation algorithms." and
  "-signature-algorithms: Display a list of signature algorithms."

Observed, each command run as `env -i LC_ALL=C HOME=/tmp/h <openssl> …`
in Docker `--network none`, with a before/after listing of every file on
the root file system (`find / -xdev … -printf '%p %T@ %s\n' | sort`, then
`diff`):

- `golang:1.27` (linux/arm64): `/usr/bin/openssl version` prints
  `OpenSSL 3.5.9 29 Sep 2026 (Library: OpenSSL 3.5.9 29 Sep 2026)`.
  `list -kem-algorithms` exits 0 and lists, among RSA, EC, X25519 and
  X448, `{ 2.16.840.1.101.3.4.4.2, id-alg-ml-kem-768, ML-KEM-768, MLKEM768 } @ default`
  (and -512, -1024), `X25519MLKEM768 @ default`, `X448MLKEM1024 @ default`,
  `SecP256r1MLKEM768 @ default` and `SecP384r1MLKEM1024 @ default`.
  `list -signature-algorithms` lists `ML-DSA-44`, `ML-DSA-65`,
  `ML-DSA-87` and SLH-DSA. No file differed (36788 files listed).
- `buildpack-deps:bookworm-scm`: `OpenSSL 3.0.22 25 Aug 2026`.
  `list -kem-algorithms` exits 0 and prints one line,
  `{ 1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption } @ default`;
  the signature list has RSA, DSA, ED25519, ED448, SM2, ECDSA, HMAC,
  SIPHASH, POLY1305 and CMAC, no ML-DSA. No file differed (14574 files).
- This Mac: `/usr/bin/openssl version` prints `LibreSSL 3.3.6`;
  `list -kem-algorithms` exits 0 with empty standard output and
  `openssl:Error: 'list' is an invalid command.` on standard error.
  `/opt/homebrew/bin/openssl` prints
  `OpenSSL 4.1.0 23 Oct 2026 (Library: OpenSSL 4.1.0 23 Oct 2026)` and
  lists the same ML-KEM entries as 3.5.9 plus `curveSM2MLKEM768`.
  `/usr/bin` comes first on this Mac's PATH, so the first openssl found
  is LibreSSL. The test fixtures in `internal/opensslcheck/testdata` are
  the two Docker outputs.

`openssl.mlkem` (`internal/opensslcheck`) has two tables from the names
above. An entry whose names include a hybrid, X25519MLKEM768,
X448MLKEM1024, SecP256r1MLKEM768 or SecP384r1MLKEM1024, makes it
`capable` (`protected` before the `capable` status, branch
fix-pre-release: the list shows what the binary can do, not a connection
that used it), with the hybrid lines as Evidence (all four are listed by
stock 3.5.9 above). Pure ML-KEM-512/768/1024 or MLKEM512/768/1024 without
a hybrid is `unknown`, the names in Detail and "no hybrid listed"; no
ML-KEM name at all is `unprotected`. It reports ML-DSA-44/65/87 in Detail
only. Every non-empty line must have
the form `  { names } @ provider` or `  NAME @ provider`, or the output is
unknown. Listing ML-KEM shows what the binary can do, not that any
connection uses it.

### Disk encryption: Linux LUKS (read and observed 2026-12-03)

Sources:

- cryptsetup `lib/libdevmapper.c`,
  https://gitlab.com/cryptsetup/cryptsetup/-/raw/main/lib/libdevmapper.c:
  "UUID has format: CRYPT-<devicetype>-[<uuid>-]<device name>", with the
  examples `CRYPT-PLAIN-name` and
  `CRYPT-LUKS1-00000000000000000000000000000000-name`; `dm_prepare_uuid`
  drops the dashes of the LUKS UUID.
- Linux `Documentation/ABI/testing/sysfs-block-dm`: `/sys/block/dm-<num>/dm/name`
  "Read-only string containing mapped device name." and `dm/uuid`
  "Read-only string containing DM-UUID or empty string if DM-UUID is not
  set." (since 2.6.29).
- Linux `Documentation/ABI/stable/sysfs-devices`: `/sys/devices/*/dev`
  "Major and minor numbers … (in <major>:<minor> format)".
- Linux `block/holder.c`: "/sys/block/dm-0/slaves/sda --> /sys/block/sda";
  `block/genhd.c` creates a `slaves` directory for every disk (partitions
  have none).
- Linux `Documentation/filesystems/proc.rst` 3.5, `/proc/<pid>/mountinfo`:
  the field list, ending in optional fields, a `-` separator, the file
  system type and the mount source, as in
  `36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw,errors=continue`.

Observed in a privileged `debian:trixie` container (cryptsetup 2.7.5,
loop devices, `--network none`):

- a LUKS2 mapping `l2`: `dm-0/dm/uuid` is
  `CRYPT-LUKS2-35443b9097b04222b8d080df555293e8-l2`, `slaves/loop7`;
- a LUKS1 mapping `l1`: `CRYPT-LUKS1-e5320421…-l1`, `slaves/loop8`;
- a plain dm-crypt mapping `pl`: `CRYPT-PLAIN-pl`, `slaves/loop9`;
- an LVM linear volume on `l2`: `LVM-testvgtestlv`, `slaves/dm-0`.

`disk.luks` (`internal/diskcheck`) runs no program. It takes the last
mountinfo line mounted on `/`, finds its block device in
`/sys/class/block` by `<major>:<minor>` (or, for btrfs's anonymous 0:N,
by resolving a `/dev/…` source, then every btrfs member: "btrfs members"
below), and walks `slaves` up to 8 levels. Every
leaf of the chain must pass through a `CRYPT-LUKS1-` or `CRYPT-LUKS2-`
mapping for `protected`, which also needs at least one member device and
at least one LUKS layer seen (an empty walk is `unknown`); Evidence carries
that prefix and the dm name, not the UUID. A chain read with no dm-crypt layer is `unprotected`; plain
dm-crypt, a partial chain, an unreadable attribute and a root with no
block device (overlay, tmpfs, ZFS) are `unknown`. It does not read the
cipher, the key slots, the TPM binding or any other volume.

### btrfs members (read and observed 2026-12-03)

- btrfs-progs `Documentation/ch-sysfs.rst` (kdave/btrfs-progs devel,
  b32e9669f88ada35c203513ff0d8c7aaa017d91f): "UUID/devices/NODE/  Symlink
  to each block device sysfs  5.6"; "UUID/devinfo/DEVID/  Btrfs specific
  info for each device  5.6".
- Linux `fs/btrfs/sysfs.c` (torvalds/linux master,
  007722b8211f7b34fdf21b1e6a9c32497633ea29), `btrfs_sysfs_add_device`:
  the `devices/` link is made only `if (device->bdev)`, named after the
  block device's kobject; the `devinfo/<devid>` directory is made for every
  device. A member with no block device (a missing device of a degraded
  mount) therefore has a `devinfo` entry and no `devices` link.

Observed in a privileged `debian:trixie` container with btrfs-progs 6.14
and cryptsetup (`--network none`, kernel 7.2.12, two 300 MB LUKS2 loop
mappings `pqa`/`pqb` with a test passphrase and one plain loop device; the
`/dev/mapper/<name> -> ../dm-N` symlinks that udev makes were made by hand,
because the container has no udev; pqcheck ran as
`chroot /mnt /pqcheck audit --json` with `/proc`, `/sys` and `/dev` bound
in, so the btrfs is `/` in its mountinfo). Every mapping and loop device
was gone afterwards (`dmsetup ls`: "No devices found"; `losetup -l` empty).

| btrfs | mountinfo source | `devices/` | `devinfo/` | 34030f2 | now |
| --- | --- | --- | --- | --- | --- |
| raid1 on `pqa`, `pqb` | `0:172 … btrfs /dev/mapper/pqa` | `dm-0`, `dm-1` | `1 2` | protected | protected |
| `pqa` + plain `loop2` | `0:172 … btrfs /dev/mapper/pqa` | `dm-0`, `loop2` | `1 2` | protected | unknown |
| plain `loop2` | `0:172 … btrfs /dev/loop2` | `loop2` | `1` | unprotected | unprotected |

The second row is the false `protected` the earlier code gave: it followed
only the mount source. `disk.luks` now, for a btrfs root, finds the one
`/sys/fs/btrfs/<uuid>` whose `devices/` lists the source's block device,
walks every `devices/` entry, and gives `protected` only if each one is
covered by LUKS. No such directory, more than one, an unreadable
`devices/` or `devinfo/`, or a count that differs between them is
`unknown`. The filesystem UUID enters no finding. Without the udev
symlink (cryptsetup's own `/dev/mapper/pqa` device node, as in this
container before the links were made), the source does not resolve to a
`/sys/class/block` name and the result is `unknown`.

Seed and sprout, observed 2026-12-04 with the same image, recipe and
pqcheck at 9284b33 (300 MB loop devices; LUKS2 mappings `pqs`/`pqt`).
The seed was made with `mkfs.btrfs` and `btrfstune -S 1`, mounted `ro`,
then `btrfs device add -f /dev/mapper/pqt /mnt`. In both cases
`btrfs filesystem show` gave "Total devices 2", devid 1 the seed and
devid 2 the sprout, and every mapping and loop device was gone afterwards
(`dmsetup ls`: "No devices found"; `losetup -l` empty).

| seed / sprout | mounted by | mountinfo source | `devices/` | `devinfo/` | `disk.luks` |
| --- | --- | --- | --- | --- | --- |
| `pqs` / `pqt` | `mount -o remount,rw /mnt` after the add | `0:204 … btrfs /dev/mapper/pqt` | `dm-0`, `dm-1` | `1 2` | protected |
| plain `loop0` / `pqt` | `umount`, `btrfs device scan /dev/loop0`, `mount /dev/mapper/pqt /mnt` | `0:204 … btrfs /dev/mapper/pqt` | `dm-0`, `loop0` | `1 2` | unknown |

The seed device is listed under the sprout's `devices/` and `devinfo/`,
so a plain seed under a LUKS sprout is not reported `protected`; the
second row's Detail reads "dm-crypt layers dm-0 dm/name pqt, dm/uuid
CRYPT-LUKS2-… cover only part of it or are not LUKS".

### Disk encryption: macOS FileVault (read and observed 2026-12-03)

- fdesetup(8), this Mac (macOS 27.2.1, build 26B131): "Some status related
  commands can be run from a non-root session."; "The status command will
  indicate if FileVault is On or Off."; under `isactive`: "Will return
  status 1 if FileVault is Off". The page gives no exit status for
  `status`.
- `/usr/bin/fdesetup` (root:wheel, 1278432 bytes), run as
  `env -i LC_ALL=C HOME=<new temp dir> /usr/bin/fdesetup status` from a
  non-root session, printed `FileVault is On.` and exited 0; the temp HOME
  was empty before and after.

- Apple, "Protect data on your Mac with FileVault",
  https://support.apple.com/guide/mac-help/mh11785/mac (read 2026-12-03):
  "If you have a Mac with Apple silicon or an Apple T2 Security Chip, your
  data is encrypted automatically. Turning on FileVault provides an extra
  layer of security by keeping someone from decrypting or getting access
  to your data without entering your login password."; "To set up
  FileVault, you must be an administrator"; "choose Apple menu > System
  Settings, click Privacy & Security in the sidebar, then click FileVault."

`disk.filevault` runs `/usr/bin/fdesetup status` and reports `protected`
only for exactly `FileVault is On.` with exit 0, `unprotected` only for
exactly `FileVault is Off.` with exit 0 or 1, `unknown` otherwise
(encryption in progress, another language, any other exit).

### Disk encryption: Windows BitLocker (read 2026-12-03)

- Microsoft Learn, "manage-bde status" (updated 2026-02-16),
  https://learn.microsoft.com/windows-server/administration/windows-commands/manage-bde-status:
  syntax `manage-bde -status [<drive>] [-protectionaserrorlevel] …`; it
  lists the reported items "Conversion status", "Protection status" and
  "Lock status", without the exact strings.

- Microsoft Support, "Device Encryption in Windows",
  https://support.microsoft.com/windows/device-encryption-in-windows-cf7e2b6f-3e70-4882-9532-18633605b7df
  (read 2026-12-03): "Device Encryption is a Windows feature that enables
  BitLocker encryption automatically for the Operating System drive and
  fixed drives."; "If you're using a local account, Device Encryption isn't
  turned on automatically."

`disk.bitlocker` runs `%SystemRoot%\System32\manage-bde.exe -status
<%SystemDrive%>` (SystemDrive must be one letter and a colon) and reads
the `Conversion Status` and `Protection Status` lines, decoding UTF-16 if
needed. `protected` needs `Protection On` and `Fully Encrypted` with exit
0; `unprotected` needs `Protection Off` and `Fully Decrypted` with exit 0;
everything else, suspended protection and output in another language
included, is `unknown`. It does not use `System.Volume.BitLockerProtection`.
A `SystemRoot` that is a network path (two leading slashes or
backslashes), has a `..` element, or differs, ignoring case and a
trailing separator, from the REG_SZ value
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` `SystemRoot` is
`unknown` and manage-bde is not run. When that value cannot be read (or
there is no registry reader), the finding is `unknown` and manage-bde is not
run either (review 1, item 13; `TestBitLockerNoRegistryRunsNothing`). Output
that holds a NUL byte but has an odd length is not decoded and is
`unknown`.

Registry value, observed once (GitHub Actions run 47214958555, event
pull_request, head `d5aa525d78b9b7986e3479725b14b92bb32b8312`, Windows job
144641927862 on `windows-latest`, image `windows-2025-vs2026`
20261129.326.1, 2026-12-03T22:13:57Z,
https://github.com/afsharid/pqcheck/actions/runs/47214958555). The audit
step ran `MSYS2_ARG_CONV_EXCL='*' reg.exe query 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion' /v SystemRoot`
after `manage-bde.exe -status C:` and printed:

```
BitLocker Drive Encryption: Configuration Tool version 10.0.26100
    Conversion Status:    Fully Decrypted
    Protection Status:    Protection Off
manage-bde exit: 0
SystemRoot env: C:\Windows

HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion
    SystemRoot    REG_SZ    C:\Windows
```

So on that image the value is named `SystemRoot`, has type `REG_SZ`,
holds `C:\Windows` and equals the environment's `SystemRoot`. In the same
job `pqcheck audit` printed `unprotected  disk.bitlocker  manage-bde
-status C:: Conversion Status: Fully Decrypted; Protection Status:
Protection Off`, with `"client": "C:\\Windows\\System32\\manage-bde.exe"`
in its JSON: the registry check passed and manage-bde ran. This is one
observation on one runner image (manage-bde 10.0.26100).

### Messaging (read and observed 2026-12-03)

Sources:

- Apple Security Research, "iMessage with PQ3: The new state of the art in
  quantum-secure messaging at scale", 2024-02-21,
  https://security.apple.com/blog/imessage-pq3/: "Support for PQ3 will
  start to roll out with the public releases of iOS 17.4, iPadOS 17.4,
  macOS 14.4, and watchOS 10.4" and "iMessage conversations between devices
  that support PQ3 are automatically ramping up to the post-quantum
  encryption protocol."
- Signal, "Quantum Resistance and the Signal Protocol", 2023-09-19,
  https://signal.org/blog/pqxdh/: "Our new protocol is already supported
  in the latest versions of Signal's client applications and is in use for
  chats initiated after both sides of the chat are using the latest Signal
  software." It names no version number.
- Signal Desktop `package.json` (main branch, version 8.40.0-alpha.1, via
  the GitHub API): `"name": "signal-desktop"`, `"productName": "Signal"`,
  Linux target `deb`, Windows target `nsis` without `oneClick` or
  `perMachine`. electron-builder (main branch): the per-user NSIS
  directory is `$LocalAppData\Programs\${APP_FILENAME}`
  (`templates/nsis/multiUser.nsh`), and `APP_FILENAME` is the sanitized
  package name for a one-click per-user installer
  (`getWindowsInstallationDirName` in `src/targets/targetUtil.ts`). So:
  `/Applications/Signal.app`, the deb package `signal-desktop`, and
  `%LOCALAPPDATA%\Programs\signal-desktop\Signal.exe`.
- signal.org/download/linux installs with `sudo apt install
  signal-desktop` and also offers an AppImage. snapcraft.io/signal-desktop
  and flathub.org/apps/org.signal.Signal exist (HTTP 200 and a redirect).
- This Mac: `/System/Applications/Messages.app` exists;
  `/System/Library/CoreServices/SystemVersion.plist` is XML (`<?xml` first
  bytes) with ProductVersion `27.2.1`.
- `buildpack-deps:bookworm-scm`, Docker `--network none`, as
  `env -i LC_ALL=C HOME=/tmp/h /usr/bin/dpkg-query -W
  '-f=${db:Status-Abbrev} ${Version}' <package>`: for `signal-desktop`
  it exits 1 with `dpkg-query: no packages found matching signal-desktop`
  on standard error; for `openssl` it prints `ii  3.0.22-1~deb12u2`. A
  before/after listing of the root file system showed no change outside
  the test's own files in `/tmp`.

`messaging.imessage` (macOS) and `messaging.signal` (`internal/msgcheck`)
are never `protected`: neither protocol can be observed from outside the
app. iMessage is `unprotected` when ProductVersion is below 14.4, else
`unknown`. The Signal Desktop threshold table is empty, so every Signal
finding is `unknown`, with the version and where it was read in Evidence.
Both read property lists with `machine.PlistString`, the reader the
browser audit uses: XML is parsed in-process, a binary plist goes to
`/usr/bin/plutil -extract <key> raw -o - <file>` ("plutil writes"). The
package runs only that plutil form and `/usr/bin/dpkg-query` with the
fixed arguments above; its allow-list refuses everything else.

### age (read and observed 2026-12-03)

Sources:

- age v1.3.0 release notes (published 2025-12-27,
  https://github.com/FiloSottile/age/releases/tag/v1.3.0): "age now has
  native post-quantum recipients based on HPKE with a hybrid ML-KEM-768
  KEM. The recipients start with `age1pq1...`, and the identities start
  with `AGE-SECRET-KEY-PQ-1...`." and "To generate a post-quantum keypair:
  `$ age-keygen -pq`".
- age v1.4.0 release notes (published 2026-12-01,
  https://github.com/FiloSottile/age/releases/tag/v1.4.0): "`age-keygen`
  now defaults to post-quantum keys." and "you need to re-encrypt files
  that were encrypted with legacy non-PQ keys."
- C2SP `age.md` (C2SP/C2SP, 3a891f095edb6ea2d50330fd5b1b62b428011863),
  "The MLKEM768-X25519 (i.e. X-Wing) hybrid post-quantum recipient type":
  the identity is "encoded as Bech32 with HRP `AGE-SECRET-KEY-PQ-`".
- FiloSottile/age main, 27282b6f4feedd127d810e21e119d1ca61fcbadb,
  `cmd/age/parse.go`: `parseIdentity` tests `strings.HasPrefix(s,
  "AGE-PLUGIN-")`, `"AGE-SECRET-KEY-1"` and `"AGE-SECRET-KEY-PQ-1"`
  (case-sensitive); `parseIdentities` reads lines with `bufio.Scanner` and
  skips `strings.HasPrefix(line, "#") || line == ""`;
  `parseIdentitiesFile` peeks 1024 bytes plus the armor header and treats
  the file as encrypted when `bytes.HasPrefix(p, "age-encryption")` or the
  trimmed bytes start with the armor header, and as an SSH key when they
  start with `-----BEGIN`. `cmd/age/age.go`: after `flag.Parse()`,
  `if versionFlag { … fmt.Println(Version); return }`, before any input,
  output or identity is opened.
- getsops/sops main, e122fc94e6ff8ba1c121d4beaacfaf8f941adea3,
  `age/keysource.go`: reads the file named by `SOPS_AGE_KEY_FILE` and also
  `getUserConfigDir()` joined with `sops/age/keys.txt`; on darwin
  `getUserConfigDir` returns `XDG_CONFIG_HOME` when set and not empty, else
  `os.UserConfigDir()` (Go: `$XDG_CONFIG_HOME` or `~/.config` on Unix,
  `~/Library/Application Support` on macOS, `%AppData%` on Windows). It
  also reads `SOPS_AGE_KEY` and the output of `SOPS_AGE_KEY_CMD`, which
  pqcheck does not. `parseRecipient` accepts `age1pq1` recipients.
  `parseIdentities` (re-read 2026-12-04, file SHA-256
  `20beeea3afebc72f1f4867573ebf7041d17c1f20bdd2f4fb67ac5c2ad0bff381`):
  "attempts to parse one or more age identities from the provided
  reader. One identity per line."; the `keys.txt` reader is opened with
  `allowMultipleKeysPerLine: false`. A hybrid identity added on its own
  line next to an X25519 one is therefore read too, which the age guide's
  step 2 relies on; passage passes its identities file to `age`, whose
  `parseIdentities` reads every line (above).
  The guide's append adds no blank line, so it does not rely on SOPS or
  age skipping one (below).
  `cmd/sops/main.go`: `updatekeys` "update the keys of SOPS files using
  the config file"; `rotate` (flag `in-place, i`) "generate a new data
  encryption key and reencrypt all values with the new key".
- The age guide's step 2 ends the last line of the identity file before
  appending with `{ [ -z "$(tail -c 1 "$f")" ] || echo >> "$f"; }`, one
  link of a single `&&` chain. POSIX.1-2024
  (read 2026-12-04), 2.6.3 Command Substitution,
  https://pubs.opengroup.org/onlinepubs/9799919799/utilities/V3_chap02.html#tag_19_06_03
  (page SHA-256
  `0889867a53fe12508a71e8739ec23ecdddc95e6f67697c98e26acc8ff0ec1acd`):
  "if the output ends with one or more bytes that have the encoded value
  of a <newline> character, they shall not be included in the
  replacement." `tail`,
  https://pubs.opengroup.org/onlinepubs/9799919799/utilities/tail.html
  (page SHA-256
  `792dfe494f50222bf7a71c9550b842dfb51632ca449c1c3af2ddf28b87304ad8`): a
  `-c` number with no sign is "Relative to the end of the file", and "The
  origin for counting shall be 1; that is, -c +1 represents the first
  byte of the file, -c -1 the last." So the test is empty, and nothing is
  written, when the file is empty or its last byte is a newline; else one
  newline is appended. Observed 2026-12-04 with made-up lines in a
  temporary directory, under macOS `/bin/sh`, `dash`
  (`buildpack-deps:bookworm-scm`) and busybox `sh` (`alpine:edge`), the
  last two with `--network none`: a file with no final newline, one with
  it, and an empty one each became the old bytes, a newline only where
  one was missing, then the new file; no blank line in any of them, and
  the `cp -p` copy kept the old bytes. That was the earlier block, one
  command per line with `#` comments.
- The block has no `#` comment because interactive zsh, the macOS login
  shell, treats `#` as a command name unless `INTERACTIVE_COMMENTS` is
  set. Observed 2026-12-04 on macOS with zsh 5.9: `[[ -o
  interactivecomments ]] && echo IC=on || echo IC=off` piped into
  `env -i HOME=<tmp> PATH=/usr/bin:/bin /bin/zsh -f -i` printed `IC=off`,
  and the earlier block run the same way printed
  `zsh: command not found: #` and `cp: : No such file or directory`, left
  the identity file unchanged, and ran `age-keygen`, whose output its
  last line then deleted.
- The current block (`f=…`, then `[ -f "$f" ] && cp -p … && age-keygen
  -pq -o new-keys.txt && { … } && cat new-keys.txt >> "$f" && rm
  new-keys.txt`), taken from `docs/guides/age.md` as written, observed
  2026-12-04. `age-keygen` was a made-up shell script that writes three
  obviously fake lines and, like v1.4.0, refuses an existing output; the
  identity files held made-up lines. Each run was
  `env -i HOME=<tmp>/home PATH=<tmp>/bin:/usr/bin:/bin <shell> < block`
  in an empty working directory, under macOS `/bin/zsh -f -i` (zsh 5.9,
  `INTERACTIVE_COMMENTS` off) and `/bin/sh`, and with `--network none`
  under `dash` and `bash` (`buildpack-deps:bookworm-scm`) and busybox
  `sh` (`alpine:edge`). The same in all five:
  - last line without a newline: exit 0; the file became the old bytes,
    `\n`, then the three new lines; `keys.txt.backup` held the old bytes
    and `new-keys.txt` was gone;
  - last line with a newline: exit 0; the old bytes then the new lines,
    no blank line; same backup, `new-keys.txt` gone;
  - no identity file: exit 1; no file was made, `age-keygen` did not
    run;
  - the `f=` line left out, so `f` is unset: exit 1; no file was made,
    `age-keygen` did not run.
- FiloSottile/passage main, 4e4c5ae14be91833791d45608f50868175c1490f,
  `src/password-store.sh`:
  `IDENTITIES_FILE="${PASSAGE_IDENTITIES_FILE:-$HOME/.passage/identities}"`;
  recipients come from the nearest `.age-recipients`; usage
  "`$PROGRAM reencrypt [--path=subfolder,-p subfolder]` Selectively
  reencrypt existing passwords."
- `age-keygen --help`, v1.4.0 (container below): usage
  `age-keygen [-pq=false] [-o OUTPUT]`; "-pq=false  Generate a classic
  X25519 key pair, instead of a post-quantum hybrid ML-KEM-768 + X25519
  one."; "If OUTPUT already exists, it is not overwritten."

Observed in Docker (`debian:trixie`, `--network none`, linux/arm64) with
Debian's `age` 1.2.1-1+b5 and the release archive
`age-v1.4.0-linux-arm64.tar.gz` (binary sha256
`e4421cf4609c8a83ed592883e4db33e52749652dd112278acadd86af89cbebec`),
each run as `env -i LC_ALL=C HOME=/tmp/h <age> --version </dev/null`
between two listings of every path on the root file system (path, mtime,
size, mode) and two process listings: 1.2.1 printed `1.2.1`, 1.4.0
printed `v1.4.0`, both exit 0; 6913 entries before and after, no entry
changed, no process left. In the same container, `age-keygen` from v1.4.0
wrote `# created: …`, `# public key: age1pq1…` and a line starting
`AGE-SECRET-KEY-PQ-1`; with `-pq=false` the lines start `age1` and
`AGE-SECRET-KEY-1`. Only the prefixes were printed.

`files.age` (`internal/agecheck`) runs only `<age> --version` for up to
four `age` executables on the absolute PATH entries; the version is shown
and never judged. It reads, through `regfile` with a 1 MiB cap, the SOPS
and passage files above whole into memory (an environment value is used
only when it is an absolute path; on Windows a drive path, see "Windows
paths from PATH and the environment"; a default under the home directory
is used only when the home is absolute, and an empty or relative home
makes that location a file not read, so the finding is `unknown`) and
counts lines by those prefixes after the same skips as
age; no line text is kept. Any `AGE-SECRET-KEY-1` line is `unprotected`;
`protected` needs at least one `AGE-SECRET-KEY-PQ-1` line and no other
kind, no plugin identity and no file it could not judge (unreadable,
encrypted or PEM). Everything else is `unknown`.

Sources pqcheck does not read (review 1, item 4; read 2026-12-04):

- getsops/sops v3.13.3 (tag object `3be48d73cbca74347b17f2c5b8fba49bd88c09ef`,
  commit `26e2f4784ca61353082c32dbd987c25eda086dc9`, from
  `git ls-remote`), `age/keysource.go` L29-L48,
  https://github.com/getsops/sops/blob/26e2f4784ca61353082c32dbd987c25eda086dc9/age/keysource.go#L29-L48:
  `SopsAgeKeyEnv = "SOPS_AGE_KEY"` ("a string list of age keys"),
  `SopsAgeKeyCmdEnv = "SOPS_AGE_KEY_CMD"` ("a command to execute that
  returns the age keys"), `SopsAgeSshPrivateKeyCmdEnv =
  "SOPS_AGE_SSH_PRIVATE_KEY_CMD"` and `SopsAgeSshPrivateKeyFileEnv =
  "SOPS_AGE_SSH_PRIVATE_KEY_FILE"`. L359-L388,
  https://github.com/getsops/sops/blob/26e2f4784ca61353082c32dbd987c25eda086dc9/age/keysource.go#L359-L388:
  with a home directory, SOPS stats `filepath.Join(userHomeDir, ".ssh",
  "id_ed25519")` and `… "id_rsa"` and parses each that exists as an SSH
  identity. These defaults arrived in v3.10.0 (tag commit
  `4ed7060298fbcd00cafa359121ca62091b85bb6f`, from `git ls-remote`):
  `age/keysource.go` L252-L273 there,
  https://github.com/getsops/sops/blob/4ed7060298fbcd00cafa359121ca62091b85bb6f/age/keysource.go#L252-L273,
  falls back to `~/.ssh/id_ed25519`, then `~/.ssh/id_rsa`, when
  `SOPS_AGE_SSH_PRIVATE_KEY_FILE` is unset; the same file at v3.9.4, the
  last v3.9 tag (commit `e794c79e2fda8b4932cf74aded946868295e291b`),
  https://github.com/getsops/sops/blob/e794c79e2fda8b4932cf74aded946868295e291b/age/keysource.go,
  has no `id_ed25519`, `id_rsa` or `UserHomeDir` (read 2026-12-04).
- FiloSottile/passage 4e4c5ae14be91833791d45608f50868175c1490f,
  `src/password-store.sh`,
  https://github.com/FiloSottile/passage/blob/4e4c5ae14be91833791d45608f50868175c1490f/src/password-store.sh:
  L9 `AGE="${PASSAGE_AGE:-age}"`; L12
  `PREFIX="${PASSAGE_DIR:-$HOME/.passage/store}"`; `set_age_recipients`
  uses `-R "$PASSAGE_RECIPIENTS_FILE"` when it is not empty (L58-L61),
  else one `-r` per word of `PASSAGE_RECIPIENTS` (L63-L68), else walks up
  from the entry's directory to `$PREFIX` for the first
  `.age-recipients` (`-f`) and encrypts to it (L70-L82); only without one
  does it use `-i "$IDENTITIES_FILE"`.

`files.age` therefore checks each of those seven variables only for
being empty (one table per tool, `unread` in `internal/agecheck/age.go`)
and never puts a value in a finding; a set one rules out `protected`
and leaves X25519 `unprotected`. It `Lstat`s `.age-recipients` at the store
root (`PASSAGE_DIR` under `envFile`'s rules, else `~/.passage/store`) and
never opens it; one there, a stat error other than not-exist, or a root
it cannot determine rules out `protected`. Subdirectories of the store
are not searched, and the SOPS SSH key files are neither stat'ed nor
judged; both are said in the finding.

### GnuPG (read and observed 2026-12-03)

Sources, gnupg master b0b3d1de6e14b43537bb94ca912721c05899a5c5:

- `common/openpgpdefs.h`, public-key algorithm IDs: `RSA = 1`,
  `RSA_E = 2` ("RSA encrypt only (legacy)"), `KYBER = 8` ("Kyber
  (FIPS-203)"), `ELGAMAL_E = 16`, `ECDH = 18` ("RFC-6637"),
  `ELGAMAL = 20`, `X25519 = 25` ("X25519 (RFC9580)"), and
  `MLK768_25519 = 35`, `MLK1024_448 = 36`, `MLK768_NP384 = 37`,
  `MLK1024_NP521 = 38`, `MLK768_BP384 = 39`, `MLK1024_BP512 = 40`
  ("ML-KEM-768+X25519 (RFC9980)" and so on). ID 26, X448 in RFC 9580
  ([section 9.1](https://www.rfc-editor.org/rfc/rfc9580#section-9.1)), is
  not in this enum (re-read 2026-12-04, file SHA-256
  `88280eca1a06bc42c7cdcbc2bb0d48ec87459d117e9776cd6d3de16011b8392c`):
  the enum goes from 25 to 27 with no comment for 26. pqcheck's table
  leaves it out too, so a key with ID 26 is `unknown`.
- `doc/DETAILS`, `--with-colons`: field 2 validity "r :: The key has been
  revoked", "e :: The key has expired", "d :: The key has been disabled
  (deprecated - use the 'D' in field 12 instead)", "i :: The key is
  invalid", "n :: The key is not valid"; field 10 "A "grp" records puts
  the keygrip here; for combined algorithms the keygrips are delimited by
  comma."; field 12 "e :: Encrypt" and "the primary key has uppercase
  versions of the letters to denote the _usable_ capabilities of the
  entire key, and a potential letter 'D' to indicate a disabled key";
  field 17 "For composite algorithms the first and the second algorithm
  name, delimited by an underscore, are put here." Kyber keys are stored
  as `(composite-key(<ecckey>)(<kyberkey>))`.
- `NEWS`: 2.5.0 (2024-07-05) "gpg: Support composite Kyber+ECC public
  key algorithms." and "Allow algo string "pqc" for --quick-gen-key.";
  2.4.1 (2023-04-28) "If the ~/.gnupg directory does not exist, the
  keyboxd is now automagically enabled."; 2.5.23 (2026-09-22) "New option
  --allow-9980 to enable the processing of RFC-9980 specified data
  structures."

Observed in Docker (`--network none`, linux/arm64) with GnuPG 2.2.40
(`debian:bookworm`), 2.4.7 (`debian:trixie`) and 2.5.22 (`alpine:edge`,
libgcrypt 1.12.4). A test home was made first (an RSA key, an
ed25519/cv25519 key, on 2.5 a `pqc` key, and one public key imported
without its secret), the agent was stopped, and then each command ran as
`env -i LC_ALL=C <command> </dev/null` between two listings of every path
on the root file system (path, mtime, size, mode) and two process
listings:

| Command | 2.2.40 | 2.4.7 | 2.5.22 |
| --- | --- | --- | --- |
| `gpg --version` | no change, no process | no change, no process | no change, no process |
| `gpg --homedir H --no-options --batch --no-tty --no-autostart --lock-never --no-auto-check-trustdb --trust-model always --no-default-keyring --keyring H/pubring.kbx --with-colons --with-keygrip --list-keys` | no change, no process; `diff -r` of H against a copy: none | same | same |
| `gpg --homedir H --with-colons --list-keys` | `checking the trustdb`; `H/trustdb.gpg` and `H` rewritten | same | same |

Records seen with the first listing (fields 2, 4, 12, 17): RSA
`pub:-:3072:1:…:scSC`; ed25519 `pub:-:…:22:…:scESC…:ed25519` with
`sub:-:…:18:…:e…:cv25519`; 2.5 `pqc`: `pub:-:384:19:…:brainpoolP384r1`
with `sub:-:768:8:…:e…:ky768_bp256` and a `grp` record holding two
comma-separated keygrips; 2.5 `--quick-add-key <fpr> ky768_cv25519 encr`:
`sub:-:768:8:…:e…:ky768_cv25519`. With `--trust-model always` field 2 of
a usable key is `-`; a revoked key is `pub:r` with `sub:r`, a subkey
revoked through `--edit-key` `revkey` is `sub:r`, an expired subkey is
`sub:e`, and a key disabled through `--edit-key` `disable` keeps `pub:-`
and shows `scESCD` in field 12. Every own key's keygrip had a file
`private-keys-v1.d/<keygrip>.key`; the imported public key's did not.
A home made by plain `gpg --list-keys` with `HOME` set held
`pubring.kbx` and `trustdb.gpg` on 2.2.40 and 2.4.7 (Debian), and
`common.conf` (`use-keyboxd`) and `public-keys.d/pubring.db` on 2.5.22
(Alpine). The guide's steps on 2.5.22: `--quick-add-key <fpr>
ky768_cv25519 encr 2y` exits 0, and `--list-secret-keys --keyid-format
long` then prints `ssb   cv25519/… [E]` and `ssb   ky768_cv25519/… [E]
[expires: …]`.

`files.gnupg` (`internal/gpgcheck`) runs `gpg --version` for up to four
`gpg` on PATH, and only for the first one, only when its first line is
exactly `gpg (GnuPG) X.Y.Z` with a family of 2.2, 2.4 or 2.5 (any other
first line, such as a renamed build or a version suffix, was not observed
and is `unknown`), only off Windows, only when the home (`GNUPGHOME` if
absolute, else `~/.gnupg` under an absolute home directory; an empty or
relative home is `unknown`) exists, keyboxd is ruled out as below, and it
has a regular `pubring.kbx`, the first listing above. From it, a `pub` or
`sub` with `e` in field 12 counts when field 2 is not `r`, `e`, `d`, `i`
or `n`, its primary has no `D`, and it is in an own certificate. A
certificate is a `pub` record and the `sub` records up to the next `pub`
(a `sub` before any `pub` is `unknown`). It is own when a file
`private-keys-v1.d/<keygrip>.key` exists for any keygrip (40 hex digits,
from the `grp` records) of any of its keys, whatever their capability or
validity; a certificate with no such file is someone else's and is not
counted. Every keygrip of every key is checked: the name is followed
through symlinks and nothing is opened, and a name that is not a regular
file, or that cannot be checked, makes the finding `unknown`. A name that
is a link with no target (`os.Stat` reports it missing, `os.Lstat` finds
it) makes its certificate own but is not counted as a file; then any own
usable classical key still gives `unprotected`, and otherwise the finding
is `unknown`, never `protected`, since pqcheck cannot tell which key the
link stood for. This is pqcheck's precaution rule too. Counting a
key with no secret key file of its own is pqcheck's precaution rule, not
a claim about GnuPG: an encryption subkey whose secret part is not on
this machine (deleted, kept elsewhere, a broken link) is still in the
published certificate, and senders can encrypt to it wherever its secret
part is. What the own/others split rests on is the observation above:
every own key's keygrip had a file and the imported key's had none. A
certificate with files for only some of its keys was not observed.

keyboxd: observed above is only that a 2.5.22 home made with keyboxd
held `common.conf` with `use-keyboxd` and `public-keys.d/pubring.db`.
The rest is pqcheck's precaution rule, not a claim about GnuPG: keyboxd
is ruled out only when `common.conf` is missing, or is read and has no
`use-keyboxd` line, and `public-keys.d/pubring.db` does not exist. A
`common.conf` that cannot be read for another reason, or a `pubring.db`
that exists or cannot be checked, is `unknown`. Which of these files
GnuPG itself consults to choose keyboxd was not read in its source.

Any counted key with ID 1, 2, 16, 18, 20 or 25 is `unprotected`;
`protected` needs at least one, all with ID 8 or 35-40. User IDs are not
read. The same binary in the containers above, as `pqcheck audit --json`
with `GNUPGHOME` set: an ed25519/cv25519 home was `unprotected` on all
three (`1 ECDH (cv25519)`), an ed25519 + `ky768_cv25519` home on 2.5.22
`protected`, and the keyboxd home on 2.5.22 `unknown`; no path and no
process changed.

### WireGuard (read and observed 2026-12-04)

Sources, wireguard-tools master ba8556ce45c230906041a1a04450b7b638057917:

- `src/man/wg.8`, `set`: the preshared key "adds an additional layer of
  symmetric-key cryptography to be mixed into the already existing
  public-key cryptography, for post-quantum resistance." `WG_HIDE_KEYS`:
  "If set to never, then the pretty-printing show sub-command will show
  private and preshared keys in the output. If set to always, something
  invalid, or unset, then private and preshared keys will be printed as
  "(hidden)"."
- `src/show.c`: `masked_key` returns the key only when `WG_HIDE_KEYS` is
  `never`, else `(hidden)`. `pretty_print` prints `interface: NAME`,
  then `  public key:`, `  private key:`, `  listening port:`,
  `  fwmark:`, and for each peer `peer: KEY`, then
  `  preshared key:` only when `WGPEER_HAS_PRESHARED_KEY` is set, then
  `  endpoint:`, `  allowed ips:`, `  latest handshake:`, `  transfer:`,
  `  persistent keepalive:`. `show_main` with no argument lists every
  interface; an interface it cannot read goes to standard error ("Unable
  to access interface …") and the exit status is 0 if any other
  interface was read. `wg show interfaces` (exactly two arguments, else
  usage and exit 1) prints every name from `ipc_list_devices`,
  space-separated with one final newline, and nothing when there is none;
  it reads no interface.
- `src/man/wg.8` and `src/man/wg-quick.8` (re-read 2026-12-04, SHA-256
  `9e434e23208befc87b5c3efe1b8d0890d2fd297f33ab18d5d9cbe811a809c0c0` and
  `08ccc5bfd62cfa53983e858c2420d33034282e554663b45726610e80da383ff4`):
  wg(8) `set` "Sets configuration values for the specified
  <interface>"; wg-quick(8): "Running up adds a WireGuard interface",
  with "configuration found at `/etc/wireguard/INTERFACE.conf'", and
  "Running down optionally saves the current configuration, removes the
  WireGuard interface"; "SaveConfig — if set to `true', the configuration
  is saved from the current state of the interface upon shutdown." So a
  PSK given only with `wg set` lives on the running interface; after
  `wg-quick down` and `up` the interface is built from the file again and
  has it only if the file has it (or `SaveConfig = true` wrote it back).
  The WireGuard guide's step 3 rests on this.
- `src/ipc.c`: on Linux `ipc_list_devices` lists kernel interfaces
  (netlink) and userspace ones (sockets). `src/ipc-uapi-unix.h`: userspace
  sockets are `RUNSTATEDIR "/wireguard/" NAME ".sock"`; both
  `userspace_interface_file` and `userspace_has_wireguard_interface` call
  `unlink()` on a socket whose `connect` fails with `ECONNREFUSED` ("If the
  process is gone, we try to clean up the socket."), so listing or
  showing interfaces may delete a file.
- `src/ipc-linux.h`, `ipc-uapi.h`, `ipc-windows.h`, `ipc-freebsd.h` and
  `ipc-openbsd.h` set `WGPEER_HAS_PRESHARED_KEY` only when the key is not
  all zero (`key_is_zero`).
- `src/terminal.c`: colour only when `WG_COLOR_MODE` is `always`, or it
  is unset and standard output is a terminal; otherwise escape codes are
  filtered out.
- <https://www.wireguard.com/protocol/>: "If an additional layer of
  symmetric-key crypto is required (for, say, post-quantum resistance),
  WireGuard also supports an optional pre-shared key that is mixed into
  the public key cryptography." and "When pre-shared key mode is not in
  use, the pre-shared key value used below is assumed to be an all-zero
  string of 32 bytes."

Observed in Docker (`debian:bookworm`, wireguard-tools v1.0.20210914,
kernel interfaces, `--cap-add NET_ADMIN --network none`, linux/arm64),
keys made in the container and never printed:

| Case | `env -i LC_ALL=C WG_HIDE_KEYS=always wg show` |
| --- | --- |
| no interface | exit 0, no output |
| wg0 (two peers, one with a PSK), wg1 (one peer with a PSK), wg2 (no peer) | exit 0; the layout above, `private key: (hidden)` and `preshared key: (hidden)`, no escape byte |
| `WG_HIDE_KEYS` unset, or `foo` | every private and preshared key line `(hidden)` |
| `WG_COLOR_MODE=always` | 20 lines with escape codes |
| an all-zero PSK set on wg1's peer | no `preshared key` line for it |
| as uid 65534 with no capability | exit 1, no output; "Operation not permitted" per interface on standard error |

Observed 2026-12-04 in the same image plus `python3-minimal`, with a
before/after listing of every file on the container's file system
(`find / -xdev`, without /proc, /sys, /dev) and of every process's command
line around each run. A stand-in userspace interface `wgu` was a Python
script answering the UAPI `get=1` request with random keys and one peer
with a PSK, on `/var/run/wireguard/wgu.sock` (mode 0666); `wg` itself
named `/var/run/wireguard/` as its socket directory. Every run below
changed no file and left no process, except where noted.

| Case | `wg show` | `wg show interfaces` |
| --- | --- | --- |
| no interface, root | exit 0, no output | exit 0, no output |
| kernel wg0, wg1, root | exit 0, both | exit 0, `wg0 wg1` |
| kernel wg0, wg1, uid 65534 | exit 1, no output | exit 0, `wg0 wg1` |
| `wg show interfaces x` | | exit 1, usage on standard error |
| wg0, wg1 and wgu, root | exit 0, all three | exit 0, `wg0 wg1 wgu` |
| wg0, wg1 and wgu, uid 65534 | exit 0, wgu only; "Operation not permitted" for wg0 and wg1 on standard error | exit 0, `wg0 wg1 wgu` |
| a stale socket `wgs.sock` (bound, process gone), uid 65534, directory 0755 root | | exit 0; the socket stays |
| the same, root | exit 0; the socket is deleted | exit 0; the socket is deleted |

`vpn.wireguard` (`internal/wgcheck`) runs only the first `wg` on PATH,
only as `wg show` and then `wg show interfaces`, with
`WG_HIDE_KEYS=always` in the runner's fixed environment. On every system
but Windows it runs neither when this account can write to
`/var/run/wireguard` or `/run/wireguard` (`access(W_OK)`): `wg` could
delete a stale socket there, and `audit` writes no file; the finding is
`unknown`. When `wg show interfaces` fails, lists a name outside the
pattern below, or lists another set of names than the `interface:` lines
of `wg show`, the finding is `unknown` ("wg did not show every
interface"). It keeps interface names (`[A-Za-z0-9_.=+-]{1,15}`, else
`?`) and per-interface counts of `peer:` lines and of `preshared key:`
lines; any escape byte, a key line other than `(hidden)`, or a line
outside the layout above is `unknown`. Any peer without a PSK is
`unprotected`; `protected` needs at least one peer and every peer with
one. The linux/arm64 build in the container above, as `pqcheck audit
--json`: wg0 + wg1 + wg2 `unprotected` (`wg0: 1 of 2 peers with a
preshared key; …`), wg1 alone `protected`, no interface `unknown`, as
uid 65534 `unknown`. None of the public keys, private keys or the PSK
was in `audit.json` (`grep -F`; the same check found 6 lines in the
`wg show` output). With the 2026-12-04 build in the second container:
wg0, wg1 and wgu with a stale socket, as root `unknown` (the account can
write to `/var/run/wireguard`; wg not run, both sockets still there), as
uid 65534 `unknown` ("wg did not show every interface", where the
previous rule would have judged wgu alone `protected`); kernel only as
uid 65534 `unknown`; kernel only as root with no socket directory
`protected` (`wg0: 1 of 1 peers with a preshared key; wg1: 0 of 0 …`).
No key text in either `audit.json`.

### `audit` in Docker (observed 2026-12-03, linux/arm64, `--network none`)

The linux/arm64 build of commit 44b01fa, run as `env -i LC_ALL=C
HOME=/tmp/h PATH=… pqcheck audit --json` with standard input closed and a
before/after listing of the root file system: on `golang:1.27`,
`openssl.mlkem` is `protected` (OpenSSL 3.5.9); on
`buildpack-deps:bookworm-scm` it is `unprotected` (OpenSSL 3.0.22). On
both, `disk.luks` is `unknown` (`/ is overlay on overlay (0:122)`) and
`messaging.signal` is `unknown` (not found); exit 1. No file differed
except the listing files in `/tmp`.

### CI run 47197062702 (2026-12-03, commit 34030f2)

Jobs: macOS 144577994474 (`macos-26-arm64` 20261130.0538.1), Linux
144577995195 (`ubuntu-26.04` 20261129.15.1), Windows 144577995229
(`windows-2025-vs2026` 20261123.321.1); all green. Each audit step listed
the runner home before and after `pqcheck audit --json`.

- macOS: `/usr/bin/fdesetup status` printed `FileVault is Off.`,
  `fdesetup exit: 0`. `disk.filevault` was `unprotected`, Evidence
  `fdesetup status: FileVault is Off. (exit 0)`. Home: 6726 entries before,
  6726 after, no change.
- Linux: the `/` line of `/proc/self/mountinfo` was
  `28 1 259:1 / / rw,relatime shared:1 - ext4 /dev/root rw,discard,…`.
  `disk.luks` was `unprotected`, Evidence `/ is ext4 on /dev/root (259:1);
  chain nvme0n1p1; no dm-crypt LUKS layer`. Home: 3158 before, 3158 after,
  no change.
- Windows: `manage-bde.exe -status C:` (Git Bash, as the runner's
  administrator account) printed, in English, after the banner
  `BitLocker Drive Encryption: Configuration Tool version 10.0.26100`,
  `Volume C: [Windows]` and `[OS Volume]`, these fields:

  | Field | Value |
  | --- | --- |
  | Size | 149.89 GB |
  | BitLocker Version | None |
  | Conversion Status | Fully Decrypted |
  | Percentage Encrypted | 0.0% |
  | Encryption Method | None |
  | Protection Status | Protection Off |
  | Lock Status | Unlocked |
  | Identification Field | None |
  | Key Protectors | None Found |

  and `manage-bde exit: 0`. `disk.bitlocker` was `unprotected`, Evidence
  `manage-bde -status C:: Conversion Status: Fully Decrypted; Protection
  Status: Protection Off`. Home: 463 before, 463 after, no change. The log
  shows text as GitHub's log viewer stores it; it does not show which of
  pqcheck's two decoding paths (UTF-8 or UTF-16) ran, only that the
  fields parsed.

These runs confirm the `unprotected` values on each system. No run showed
`FileVault is On.`, `Protection On` or `Fully Encrypted`, so the
`protected` rules stay as they were: the FileVault one rests on this Mac's
own output ("Disk encryption: macOS FileVault"); the BitLocker one rests on
Microsoft's field names only and has not been observed.

### CI run 47214958555 (2026-12-03, commit d5aa525)

All three jobs green (macOS 144641927339, Windows 144641927862, ubuntu
144641927915). Of the nine Windows test failures at `7aa95a2` (job
144623952146), eight reported `--- PASS` under the same name in job
144641927862: agecheck `TestLocations` and `TestNetworkPathWindows`,
browsercheck `TestDarwin` and `TestOnlyReadOnlyCommands`, machine
`TestPlistString`, msgcheck `TestIMessage/binary_plist`,
`TestIMessage/binary_plist,_plutil_fails` and `TestSignalDarwin`. The
ninth, wgcheck `TestSocketDirWritable`, was replaced in `a3a178f` by
`TestSocketDirGuard` (`--- PASS` there) and the unix-only
`TestSocketDirWritableReal`, which Windows does not build.

### Windows paths from PATH and the environment (read 2026-12-04)

- Microsoft Learn, "File path formats on Windows systems" (updated
  2026-08-04), https://learn.microsoft.com/dotnet/standard/io/file-path-formats:
  paths "are device paths; that is, they begin with two separators and a
  question mark or period (`\\?` or `\\.`)", "are UNC paths; that is, they
  begin with two separators without a question mark or period", "are fully
  qualified DOS paths; that is, they begin with a drive letter, a volume
  separator, and a component separator (`C:\`)"; a path that begins "with a
  drive letter, a volume separator, and no component separator (`C:`)" is
  relative to that drive's current directory; UNC paths "are used to access
  network resources"; "All forward slashes (`/`) are converted into the
  standard Windows separator".

Rule (`machine.IsAbs`, `machine.IsNetwork`): on Windows, `audit` uses a
directory from PATH or the environment only when it is a fully qualified
DOS path (letter, colon, `\` or `/`). A value that starts with two
slashes or backslashes, in any mix, is a UNC or device path and is
refused before any file system call. Where it came from a named variable
(`SOPS_AGE_KEY_FILE`, `PASSAGE_IDENTITIES_FILE`, `APPDATA`,
`XDG_CONFIG_HOME`, `LOCALAPPDATA`, `ProgramFiles…`, `SystemRoot`, the home
directory), the finding names it as "a network path, which audit does not
open" and leans `unknown`; a PATH entry is skipped silently.

The home directory comes from Go's `os.UserHomeDir` (`$HOME` off
Windows), which may be empty or relative. pqcheck's rule (not a claim
about any tool): a place under the home (`~/.gnupg`, the age defaults,
`~/Applications`, the user Flatpak directories of Firefox and Signal) is
joined only to a home that is absolute and not a network path
(`machine.HomeDir`); otherwise it is not looked at, since the join would
name a file in the working directory. For `files.age` and `files.gnupg`
that makes the finding `unknown`; browser and Signal findings name the
place that was skipped.

### Release build and toolchain (read and observed 2026-12-04)

- https://go.dev/dl/?mode=json (read 2026-12-04) lists `go1.27.4` as a
  stable release (the next listed is `go1.26.11`), with source tarball
  SHA-256 `73cfb8571aec0c01177687db87163d46aa20e9779672772891aa17654d9a6099`;
  Homebrew's `Formula/g/go.rb` builds the same `go1.27.4` source URL.
- `go.mod` holds `go 1.26.0` and `toolchain go1.27.4`. On this Mac
  (macOS 27.2.1, arm64): `go version` prints `go version go1.27.4
  darwin/arm64`; `GOTOOLCHAIN=go1.26.0+auto GOENV=off go version` prints
  go1.27.4 (the toolchain line wins); `GOTOOLCHAIN=go1.26.0` prints
  go1.26.0. `scripts/release-build.sh` sets `GOTOOLCHAIN` to the
  `toolchain` line, so the release Go is that line and not the host's.
- actions/setup-go v5.6.0 (commit
  40f1582b2485089dde7abd97c1529aa768e1baff), `src/installer.ts`
  `parseGoVersionFile`: reads `go-version-file` with the regular
  expression `/^go (\d+(\.\d+)*)/m`, which is the `go` line only. It
  installs 1.26.0; the `go` command then switches to `toolchain go1.27.4`
  itself.
- Reproducibility (`make release-repro`, observed): two builds of one
  commit from different directories, each with its own GOCACHE, HOME,
  GOPATH, TMPDIR and time zone, give identical binaries and an identical
  `SHA256SUMS`. A build in a `golang` Linux container gave the same
  `SHA256SUMS` as the macOS host. The negative control
  (`make release-repro-negative`, versions v0.0.0 and v0.0.1) exits 1.
  `SHA256SUMS` for version v0.0.0 at commit c4d3f66:

  ```text
  70f7982e48aa46469cf64f5b7cd76222bfe15436a4132c0bc7585a3077fbbc38  pqcheck_darwin_amd64
  35660f3a570b4c54fd8751f1a5b2ea63aeee7b269d01ea1e419d7868ed6a127f  pqcheck_darwin_arm64
  9ce79c89467a950628d8e2b7626d637d2d4dd0e20aa879413decbc61795c3409  pqcheck_linux_amd64
  d707ad4d58e4a899835ff1c29c666f82c861c6d7ddc8c6f2463241b22811c43b  pqcheck_linux_arm64
  9e08e3c6c778ece833467cf99a5cc529cc34ae918b2e2028eff231058a11a9cb  pqcheck_windows_amd64.exe
  a25bca518ea51f3aabe9ed5d867bb315830b3e2671ce967fcc3df87b2bfca6a7  pqcheck_windows_arm64.exe
  ```

- Go's module source defaults (observed 2026-12-04 on this Mac, go1.27.4):
  `env -i PATH="$PATH" HOME=/tmp/pqgohome GOENV=off GOTOOLCHAIN=local go env
  GOPROXY GOSUMDB GONOSUMDB GOINSECURE GOPRIVATE GONOPROXY` prints
  `https://proxy.golang.org,direct`, `sum.golang.org` and four empty
  lines. `go help environment`: `GOPRIVATE, GONOPROXY, GONOSUMDB`
  "Comma-separated list of glob patterns [...] of module path prefixes
  that should always be fetched directly or that should not be compared
  against the checksum database"; https://go.dev/ref/mod#private-modules.
  `scripts/release-build.sh` exports these six values, so a caller's
  `GOPROXY=off`, `GOSUMDB=off` or `GONOSUMDB=*` does not reach the build
  (`TestReleaseBuildPinsModuleSources`).
- actions/upload-artifact README (commit
  cf430e030ddbb5b0abf93d22962f4752f3646cd9, v7.0.2), "Permission Loss":
  "File permissions are not maintained during zipped artifact upload. All
  directories will have `755` and all files will have `644`." The release
  workflow therefore compares SHA-256 values and never relies on the
  execute bit of a downloaded artifact.

### Release signature (read and observed 2026-12-04)

- OpenSSH 8.1 release notes (released 2019-10-09),
  https://www.openssh.org/txt/release-8.1: "ssh-keygen(1): add an
  experimental lightweight signature and verification ability." README
  therefore asks for OpenSSH 8.1 or later for `ssh-keygen -Y verify`.
- Observed with OpenSSH_10.5p1 on this Mac, on a dry-run signature made by
  `scripts/release-sign.sh dry-run` in a temporary directory: the README
  commands print `Good "pqcheck-release" signature for pqcheck-release with
  ED25519 key SHA256:…` (exit 0) and `pqcheck_linux_amd64: OK` (exit 0); a
  changed `SHA256SUMS` fails verification (`TestSignDryRun`).
- Microsoft Learn, about_Redirection (PowerShell 7.6, updated 2025-09-29):
  the redirection operators are `>`, `>>` and `>&1`; "stdin isn't connected
  to the PowerShell pipeline for input"; `<` gives "The '<' operator is
  reserved for future use." README's Windows check therefore runs
  `ssh-keygen` through `cmd /c`.
- A signing key with a passphrase, under a pseudo terminal (`script`), in
  a temporary directory with a made-up Ed25519 key (passphrase
  `test-passphrase`), `SSH_AUTH_SOCK` unset. OpenSSH_10.5p1 on this Mac
  and OpenSSH_10.0p2 Debian-7+deb13u4 (`golang:1.27`, `--network none`):
  `ssh-keygen -y -f k </dev/null` and `ssh-keygen -q -Y sign -f k ...
  </dev/null` print `Enter passphrase for "k":` on the terminal (on the
  Mac they wait there until killed); `SSH_ASKPASS_REQUIRE=never` changes
  nothing. With `-P ''` both exit 255 at once with `Load key "k":
  incorrect passphrase supplied to decrypt private key` and print no
  prompt. `scripts/release-sign.sh sign` passes `-P ''` and then exits 2
  with `the signing key is not a readable Ed25519 private key without a
  passphrase`; a key without a passphrase still signs.

### Install scripts (observed 2026-12-04)

- `install.sh` from a 127.0.0.1 server into a temporary directory on this
  Mac (curl 8.7.1 at `/usr/bin/curl`): the installed binary has the
  extended attribute `com.apple.provenance` only, no
  `com.apple.quarantine`; `codesign -dv` shows `Signature=adhoc`
  (`flags=0x20002(adhoc,linker-signed)`); it runs and prints `pqcheck
  v0.0.0 (go1.27.4 darwin/arm64)`.
- `scripts/install-e2e.sh` (Docker, linux/arm64, `--network none`, user
  1000:1000): with `buildpack-deps:bookworm-scm` and
  `curlimages/curl:8.23.0`, `install.sh` installs to `~/.local/bin`, the
  SHA-256 matches `SHA256SUMS`, `pqcheck version` and `pqcheck audit
  --json` run (audit exit 1), and a tampered binary installs nothing. Exit 0.
- `install.ps1` under PowerShell 7 in a linux/arm64 container, with the
  Windows platform check patched out for the trial: the same cases as the
  Go tests pass. PowerShell under qemu emulation (linux/amd64 and
  linux/arm/v7 images on this arm64 Mac) crashed while printing errors
  (exit 134 or 139, `qemu: uncaught target signal 11`); the crash is
  qemu's, not the script's. Windows itself is tested in CI only.
  Re-run at commit deca5bb with PowerShell 7.7.0 (the linux-arm64 tarball
  of the PowerShell v7.7.0 release, in a `debian:12` image, `--network
  none`): a plain local install, one through `/abs/hop` (an absolute,
  then a relative redirect) and one from `http://localhost` installed;
  a redirect to `http://redirect.invalid/...` was refused before
  connecting, a redirect loop stopped with `more than 10 redirects`, an
  uppercase digest gave `is not a SHA-256`, a second line with a bad
  digest gave `no single line`, a missing binary gave `HTTP 404`; each
  refusal said `nothing installed` and left the install directory empty.
- A `SHA256SUMS` with CRLF line ends or a UTF-8 byte order mark, at
  the code of commit e1b3162 (install.ps1 under PowerShell 7.7.0 in `pq-pwsh`, a
  linux/arm64 image, with the Windows check patched out; install.sh
  under `buildpack-deps:bookworm-scm`, curl 7.88.1, linux/arm64, user
  1000:1000; both `--network none`; and the Go tests for install.sh on
  this Mac under `C` and `en_US.UTF-8`):
  - CRLF: the CR stays in the name field, no line names the binary, and
    both scripts refuse with `no single line ... nothing installed`.
  - BOM: it stays in the first line's digest only. With the binary's
    line first, both refuse with `is not a SHA-256; nothing installed`.
    With the binary's line second, after a BOM-carrying first line for
    another file, both install, matching the clean second line. In a
    real `SHA256SUMS` the first line is `pqcheck_darwin_amd64`, so a BOM
    blocks only that binary.

### Packaging (read and observed 2026-12-04)

- winget manifest schema 1.28.0, microsoft/winget-cli
  `schemas/JSON/manifests/v1.28.0` (newest directory; commit
  dafe5e7795c6b36e2a8cea86aa9fddec898df795, 2026-07-21), JSON Schema
  draft-07:
  - installer: required `PackageIdentifier`, `PackageVersion`,
    `Installers`, `ManifestType`, `ManifestVersion`; each installer
    requires `Architecture`, `InstallerUrl` and `InstallerSha256` (pattern
    `^[A-Fa-f0-9]{64}$`); `InstallerType` allows `portable`;
    `Architecture` allows `x64` and `arm64`.
  - defaultLocale: required `PackageIdentifier`, `PackageVersion`,
    `PackageLocale`, `Publisher`, `PackageName`, `License`,
    `ShortDescription`, `ManifestType`, `ManifestVersion`.
  - version: required `PackageIdentifier`, `PackageVersion`,
    `DefaultLocale`, `ManifestType`, `ManifestVersion`.
  The three filled manifests validated against these schemas; a copy
  without `InstallerSha256` was rejected.
- winget manifest schema 1.12.0, which the templates use (read and
  checked 2026-12-04):
  - microsoft/winget-pkgs commit 51991f3f7b55c7086315acacdfab4f2dc7b30267,
    `doc/ValidationFailureGuide.md` L71-L75, `Manifest-Version-Deprecated`:
    "The recommended schema version is **1.28.0** (1.12.0 is also
    accepted)"; `doc/manifest/README.md` L10-L21 lists 1.28.0, 1.12.0,
    1.10.0, 1.9.0, 1.7.0 and marks 1.0.0 to 1.6.0 "(deprecated)".
    <https://github.com/microsoft/winget-pkgs/blob/51991f3f7b55c7086315acacdfab4f2dc7b30267/doc/ValidationFailureGuide.md#L71-L75>,
    <https://github.com/microsoft/winget-pkgs/blob/51991f3f7b55c7086315acacdfab4f2dc7b30267/doc/manifest/README.md#L10-L21>.
  - microsoft/winget-cli commit 794d29b57265de6508aae1fefb41839b7e7a1006,
    `schemas/JSON/manifests/v1.12.0/manifest.installer.1.12.0.json`
    L55-L70: `InstallerType` allows `portable`; `portable` is absent from
    the v1.1.0 installer schema and first appears in v1.2.0. The 1.12.0
    schemas require the same fields as the 1.28.0 ones listed above.
    The three manifests `release-packaging.sh` fills for `v0.1.0-rc.1`
    validated against the three 1.12.0 schemas (Python `jsonschema` in
    Docker `python:3-slim`); a copy without `InstallerSha256` was rejected
    ("'InstallerSha256' is a required property").
    <https://github.com/microsoft/winget-cli/blob/794d29b57265de6508aae1fefb41839b7e7a1006/schemas/JSON/manifests/v1.12.0/manifest.installer.1.12.0.json#L55-L70>,
    <https://github.com/microsoft/winget-cli/blob/794d29b57265de6508aae1fefb41839b7e7a1006/schemas/JSON/manifests/v1.12.0/manifest.defaultLocale.1.12.0.json>,
    <https://github.com/microsoft/winget-cli/blob/794d29b57265de6508aae1fefb41839b7e7a1006/schemas/JSON/manifests/v1.12.0/manifest.version.1.12.0.json>,
    <https://github.com/microsoft/winget-cli/blob/794d29b57265de6508aae1fefb41839b7e7a1006/schemas/JSON/manifests/v1.2.0/manifest.installer.1.2.0.json#L67>,
    <https://github.com/microsoft/winget-cli/blob/794d29b57265de6508aae1fefb41839b7e7a1006/schemas/JSON/manifests/v1.1.0/manifest.installer.1.1.0.json>.
  - microsoft/winget-cli tag v1.11.510 (commit
    cf4eb460366da3319c6f4eddd20a907c1fe266dd, from `git ls-remote`),
    `src/AppInstallerCommonCore/Public/winget/ManifestCommon.h` L45-L51:
    the newest manifest version it names is `s_ManifestVersionV1_10 =
    "1.10.0"`. The CI runner's winget is v1.11.510, so its schema header
    warning (see "Release and CI workflows, third run") is expected with
    1.12.0 too; not observed. The release workflow's tolerance for exit
    -1978335192 with that one warning per file stays.
    <https://github.com/microsoft/winget-cli/blob/cf4eb460366da3319c6f4eddd20a907c1fe266dd/src/AppInstallerCommonCore/Public/winget/ManifestCommon.h#L45-L51>.
- winget-pkgs puts manifests under the lower-case first letter of the
  identifier, for example `manifests/m/Microsoft/PowerShell/<version>`;
  pqcheck's go to `manifests/a/afsharid/pqcheck/<version>`.
- Homebrew/brew commit 18640908793a346a16760817020cf97775260b3f:
  `Library/Homebrew/extend/ENV/super.rb` sets `self["GOTOOLCHAIN"] =
  "local"`, so a formula builds with Homebrew's own `go`, not the
  `toolchain` line; the Homebrew binary is therefore not expected to equal
  the release binary. `Library/Homebrew/formula.rb` defines
  `std_go_args(output: bin/name, ldflags: nil, gcflags: nil, tags: nil)`.
- Homebrew/brew commit 683ae7ad0065337df60ab7cfea3de3244e91dba4 (read
  2026-12-04):
  - `Library/Homebrew/ast_constants.rb` L10-L17,
    `FORMULA_COMPONENT_PRECEDENCE_LIST`: `url`, `mirror`, `version`,
    `sha256`, in that order; `pqcheck.rb.in` puts `version` between `url`
    and `sha256`. <https://github.com/Homebrew/brew/blob/683ae7ad0065337df60ab7cfea3de3244e91dba4/Library/Homebrew/ast_constants.rb#L10-L17>.
  - `Library/Homebrew/resource_auditor.rb` L77-L90 runs every `audit_*`
    method unless `--only`/`--except` leaves it out, and L93-L108
    `audit_version` reports "`version #{version_text}` is redundant with
    version scanned from URL" when `Version.detect` on the URL gives the
    same text; neither depends on `--strict` or on the tap. L97-L101
    report another problem first only for a core or GitHub Packages
    formula whose version is not an OCI tag
    (`github_packages.rb` L81, `^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$`);
    `0.1.0` and `0.1.0-rc.2` are OCI tags.
    <https://github.com/Homebrew/brew/blob/683ae7ad0065337df60ab7cfea3de3244e91dba4/Library/Homebrew/resource_auditor.rb#L77-L108>,
    <https://github.com/Homebrew/brew/blob/683ae7ad0065337df60ab7cfea3de3244e91dba4/Library/Homebrew/github_packages.rb#L81>.
  - `Library/Homebrew/version.rb` L383 `NUMERIC_WITH_DOTS`, L392
    `PRERELEASE_SUFFIX` (`alpha`, `beta`, `pre`, `rc`, case-insensitive),
    L468-L472 a `StemParser` for `.../archive/v2.074.0-rc1.tar.gz`;
    `Library/Homebrew/test/version_spec.rb` L716-L717 expects `2.074.0-rc1`
    from that URL. So for `.../archive/refs/tags/v0.1.0.tar.gz` or
    `v0.1.0-rc.2.tar.gz` the formula's explicit `version` equals the
    scanned one, and `brew audit` may call it redundant. No workflow runs
    `brew audit`; `release-packaging.sh` writes the `version` line so the
    formula's version does not depend on that scan (`TestFormulaVersion`).
    <https://github.com/Homebrew/brew/blob/683ae7ad0065337df60ab7cfea3de3244e91dba4/Library/Homebrew/version.rb#L383-L392>, <https://github.com/Homebrew/brew/blob/683ae7ad0065337df60ab7cfea3de3244e91dba4/Library/Homebrew/version.rb#L468-L472>,
    <https://github.com/Homebrew/brew/blob/683ae7ad0065337df60ab7cfea3de3244e91dba4/Library/Homebrew/test/version_spec.rb#L716-L717>.
- Release tags: `scripts/release-tag.sh` holds the one rule,
  `^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$` (after the
  hyphen, dot-separated identifiers, none empty); the release workflow's
  "mode and version" step and `release-packaging.sh` call it
  (`TestReleaseTagRule`, `TestReleaseWorkflowTagRule`).

### Release and CI workflows, first run (observed 2026-12-04, commit ffaf289)

Release run <https://github.com/afsharid/pqcheck/actions/runs/47232971789> and CI run <https://github.com/afsharid/pqcheck/actions/runs/47232971677>, both on the merge of ffaf289 into
`main`'s e732ff2. Log lines are from each job's plain log.

- Build job 144704596794, `ubuntu-26.04` image, `go version go1.27.4
  linux/amd64` (line 150): `SHA256SUMS` for v0.0.0 (lines 232-237) equals,
  on all six lines, the one in "Release build and toolchain" above. On
  this Mac (darwin/arm64, go1.27.4), `sh scripts/release-build.sh v0.0.0
  <empty dir>` at commit 1c50f72 gave the same six lines again (`diff`
  printed nothing).
- Install job 144709028159, Windows image `windows-2025-vs2026`
  20261129.326.1 (lines 17-18):
  - Git for Windows' `ssh-keygen` (`OpenSSH_10.6p1, OpenSSL 3.5.9 29 Sep
    2026`, line 187) printed `Good "pqcheck-release" signature` (line 188)
    and `Signature verification failed: incorrect signature` for a
    changed `SHA256SUMS` (lines 189, 191).
  - `cmd /c "C:\Windows\System32\OpenSSH\ssh-keygen.exe -Y verify ... <
    SHA256SUMS"` from Windows PowerShell 5.1 printed `Good
    "pqcheck-release" signature` (lines 195, 209); `Get-FileHash` gave
    `9E08E3C6...A9CB` (line 210), the `pqcheck_windows_amd64.exe` line of
    `SHA256SUMS`.
  - `Invoke-RestMethod <url>/install.ps1 | Invoke-Expression` installed
    under Windows PowerShell 5.1.26100.33822 (lines 232, 240) and
    PowerShell 7.6.10 (lines 252, 263-267), as did running the file under
    PowerShell 7.6.10. All three copies, fetched from `http://127.0.0.1`
    by the `Invoke-WebRequest -OutFile` of that install.ps1, had no
    `Zone.Identifier` stream (lines 289-291).
  - winget at `C:\Users\runneradmin\AppData\Local\Microsoft\WindowsApps\winget.exe`
    (line 335), version `v1.11.510` (line 336). `winget validate
    --manifest` on the three 1.28.0 manifests printed `Manifest validation
    succeeded with warnings.` (line 379) and one `Manifest Warning: The
    schema header URL does not match the expected pattern. Value: #
    yaml-language-server:
    $schema=https://aka.ms/winget-manifest.<type>.1.28.0.schema.json Line:
    1, Column: 25` per file (lines 380-382), and exited -1978335192
    (0x8A150028, line 384). The workflow accepts that code only with that
    warning and no other.
- Install job 144709028147, `macos-26-arm64` image (line 17), Homebrew
  7.0.17 (line 260): with a local tap and `brew tap homebrew/core
  --force` (cloning from 00:12:33.9, line 283, to 00:15:28.3, line 285,
  about 3 minutes), the formula built from source with Homebrew's go
  1.27.4 bottle (`go build -ldflags=-s -w -s -w -X main.version=v0.0.0
  ./cmd/pqcheck`, built in 9 seconds) and `brew test` printed `pqcheck
  v0.0.0 (go1.27.4 darwin/arm64)` (lines 349-351). The job passed.
- macOS `/bin/sh` is `GNU bash, version 3.2.57(1)-release` on this Mac.
  `LC_ALL=en_US.UTF-8 /bin/sh -c 'case AAAA in *[!0-9a-f]*) echo reject;;
  *) echo ACCEPT;; esac'` prints `ACCEPT`: under that locale a bracket
  range follows collation, so `[a-f]` takes uppercase A to E. CI's
  macOS check job 144704597198 failed on it
  (`TestPackagingRefusesBadInput/uppercase_source_sha256`, line 830).
  Every POSIX script that checks a pattern now sets `LC_ALL=C` first.
- CI's Windows check job 144704596885 runs `go test` from `pwsh.EXE`
  (lines 192, 197). Every `powershell` (5.1) install subtest failed with
  `Get-FileHash is missing` (lines 726, 734, ...), while the `pwsh`
  subtests passed. install.ps1 now hashes with
  `System.Security.Cryptography.SHA256`.

### Release and CI workflows, second run (observed 2026-12-04, commit fc8b5ea)

Release run <https://github.com/afsharid/pqcheck/actions/runs/47239878813>
and CI run <https://github.com/afsharid/pqcheck/actions/runs/47239878629>,
both `pull_request` events for head commit fc8b5ea; every job succeeded
(the tag-only `release` job 144738673184 was skipped). Every job checked
out the pull request's merge commit, not fc8b5ea itself: `HEAD is now at
2511fd4 Merge fc8b5ea36c90b32dbce7b2bc4185925e120fa260 into
e732ff2f3916cb0ffeef046cee6dabf2438881d4` (build job line 120), and
`release-repro: commit 2511fd4dfa3eeb0d0fafa30f1491f7d39afe44f3` (build
job line 12420). Merge commit 2511fd4 has parents e732ff2 and fc8b5ea and
tree 5634d36e1a76ba85fce35057017433626dce9d38 (GitHub's git commits API),
the same tree as `git rev-parse 'fc8b5ea^{tree}'`; so the files built and
tested are fc8b5ea's. Line numbers are from each job's plain log (`gh api
.../actions/jobs/<id>/logs`, ANSI escapes removed).

- CI check jobs, each `go test -v -count=1 ./...` with go1.27.4; no
  `--- FAIL` line in any of the three logs:
  - Windows 144728408493, `windows-2025-vs2026` 20261123.321.1 (lines
    17-18), run from `pwsh.EXE` (lines 196-197): the seven Windows
    PowerShell 5.1 subtests of `TestInstallRefusesBadRelease` pass (lines
    757-763), where the first run failed with `Get-FileHash is missing`;
    `TestInstallRedirects` passes for `powershell` and `pwsh` (lines
    778-784); `ok .../internal/release` (line 846).
  - macOS 144728408794, `macos-26-arm64` 20261130.0538.1 (lines 17-18):
    `TestPackagingRefusesBadInput/en_US.UTF-8/uppercase_source_sha256`
    passes (line 921), the first run's failure, as do the `C` case (line
    906) and the `sh-en_US.UTF-8` install subtests (for example line
    795); `ok .../internal/release` (line 928).
  - Linux 144728408951, `ubuntu-26.04` 20261129.15.1 (lines 17-18): `ok
    .../internal/release` (line 13046).
- Build job 144728408108, `ubuntu-26.04` (line 17), event `pull_request`,
  `mode=dry-run version=v0.0.0` (lines 12318-12322):
  - `release-build: v0.0.0 with go1.27.4`; the six SHA-256 lines (lines
    12331-12337) equal those in "Release build and toolchain" above.
  - `scripts/install-e2e.sh out/dist` passes on this runner with
    `buildpack-deps:bookworm-scm (amd64)` and `curlimages/curl:8.23.0
    (amd64)`: install, `pqcheck version`, `audit exit 1`, and a tampered
    binary refused with nothing installed (lines 12350-12405).
  - `release-repro: identical` (line 12442); the negative control printed
    `release-repro: the two builds differ` and `exit 1 (want 1)` (lines
    12463-12464).
  - Dry-run signing with a throwaway key: `release-sign: signed` (line
    12471), `Good "pqcheck-release" signature` (lines 12472, 12490),
    `sha256sum -c` OK for all six (lines 12491-12496). This was
    fc8b5ea's `release-sign.sh`, before `-P ''` (commit 822ed64).
- Install job 144732509099, `windows-2025-vs2026` 20261129.326.1 (lines
  17-18), host binary `pqcheck_windows_amd64.exe`:
  - Git for Windows' `ssh-keygen` (`OpenSSH_10.6p1`, lines 186-187):
    good signature (line 188), changed `SHA256SUMS` rejected (lines
    189-191). `cmd /c "C:\Windows\System32\OpenSSH\ssh-keygen.exe -Y
    verify ..."` from Windows PowerShell 5.1: good signature (lines 195,
    209); `Get-FileHash` `9E08E3C6...A9CB` (line 210) matches line 5 of
    `SHA256SUMS` (line 211).
  - fc8b5ea's install.ps1 (the code since deca5bb, .NET SHA-256), served
    by `python -m http.server` on 127.0.0.1 (line 218): `irm | iex`
    under Windows PowerShell 5.1.26100.33822 installed (lines 232,
    240-244); under PowerShell 7.6.10, `irm | iex` (lines 252, 263-267)
    and `./install.ps1` (lines 255, 271-274) installed. The served
    Content-Type was not printed. The three copies have no
    `Zone.Identifier` stream (lines 289-291).
  - winget `v1.11.510` at
    `C:\Users\runneradmin\AppData\Local\Microsoft\WindowsApps\winget.exe`
    (lines 353-354). `winget validate --manifest` on the three manifest
    files (lines 355, 371, 390): `Manifest validation succeeded with
    warnings.` (line 397), three `Manifest Warning: The schema header URL
    does not match the expected pattern.` lines, one per file (lines
    398-400), accepted by that commit's condition (lines 326, 403). The
    log has no `Manifest Error`. Read by hand, this output also meets the
    stricter condition of commit bf412c8 (3 files, 3 warnings, no error);
    that condition has not run in CI.
  - `winget settings --enable LocalManifestFiles`: `Enabled admin setting
    'LocalManifestFiles'.` (line 404). `winget install --manifest` with
    `InstallerUrl` `http://127.0.0.1:8765/download/v0.0.0/pqcheck_windows_amd64.exe`
    (line 364): `Downloading http://127.0.0.1:8765/...` (line 408),
    `Successfully verified installer hash` (line 430), `Command line
    alias added: "pqcheck"` (line 432), `Successfully installed` (line
    434), to `...\WinGet\Packages\afsharid.pqcheck__DefaultSource\pqcheck.exe`
    (line 435); the alias printed `pqcheck v0.0.0 (go1.27.4
    windows/amd64)` (line 436).
  - All four installed copies (three from install.ps1, one from winget)
    have the `SHA256SUMS` digest and print that version (lines 489-498);
    `audit exit code: 1` (line 499), findings in lines 500-513.
  - Windows rebuild (`release-build.sh` under Git Bash, go1.27.4): the
    same six SHA-256 lines (lines 612-618), `cmp` of `SHA256SUMS` and of
    every binary passed, `Windows rebuild matches the Linux build byte
    for byte` (line 619).
- Install job 144732509062, `macos-26-arm64` 20261130.0538.1 (lines
  17-18), host binary `pqcheck_darwin_arm64`:
  - `sha256sum -c` and `shasum -a 256 -c` OK for all six (lines
    169-180); `/usr/bin/ssh-keygen` `OpenSSH_10.5p1, LibreSSL 3.3.6`
    (lines 181-182): good signature (line 183), changed `SHA256SUMS`
    rejected (lines 184-186).
  - install.sh through `curl | sh` and as a file with `PQCHECK_VERSION`
    installed (lines 217-232).
  - Homebrew 7.0.17 (line 258). The step's environment lists only
    `HOMEBREW_NO_AUTO_UPDATE`, `HOMEBREW_NO_ANALYTICS` and
    `HOMEBREW_NO_ENV_HINTS` (lines 254-256), and the step ran no `brew
    tap homebrew/core` (lines 235-248). `brew install --build-from-source`
    from the local tap fetched and poured the `go` 1.27.4 bottle (lines
    297-306), built pqcheck (`go build -ldflags=-s -w -s -w -X
    main.version=v0.0.0 ./cmd/pqcheck`, lines 308-309), and `brew test`
    printed `pqcheck v0.0.0 (go1.27.4 darwin/arm64)` (lines 343-345,
    346). The log does not show the runner's own environment or whether
    the image has a homebrew/core tap, so it does not prove the default
    API mode (see Unverified).
  - Two copies checked (lines 399-404), `audit exit code: 1` (line 405).
- Install job 144732509154, `ubuntu-26.04` 20261129.15.1 (lines 17-18),
  host binary `pqcheck_linux_amd64`: `sha256sum -c` and `shasum -a 256 -c` OK
  (lines 185-196); `/usr/bin/ssh-keygen` `OpenSSH_10.2p1
  Ubuntu-2ubuntu3.8` (lines 197-198): good signature (line 199), changed
  `SHA256SUMS` rejected (lines 200-202); install.sh through `curl | sh`
  and as a file installed (lines 233-245); two copies checked (lines
  301-306), `audit exit code: 1` (line 307).

### Release and CI workflows, third run (observed 2026-12-04, head 15dd1d1)

Release run <https://github.com/afsharid/pqcheck/actions/runs/47246839532>
and CI run <https://github.com/afsharid/pqcheck/actions/runs/47246839538>,
both `pull_request` events with `headSha` 15dd1d1 and conclusion
`success` (`gh run view <id> --json conclusion,headSha,event`). Every job
checked out `HEAD is now at 0ec964f Merge
15dd1d1718aaa4a51b953e99b7db86e37c063651 into
e732ff2f3916cb0ffeef046cee6dabf2438881d4` (build job 144752153669 line
120). Merge commit 0ec964f has parents e732ff2 and 15dd1d1 and tree
4fcde00f4083c7bd5dea818e1e51583cd57d7a84 (`gh api
repos/afsharid/pqcheck/commits/0ec964f`), the same tree as `git rev-parse
'15dd1d1^{tree}'`; 822ed64 to bf412c8 are ancestors of 15dd1d1 (`git
merge-base --is-ancestor bf412c8 15dd1d1` exits 0). So commits 822ed64
to bf412c8 ran in this run. Line numbers are from each job's plain log.

- Build job 144752153669, `Image: ubuntu-26.04` (line 17), ran
  `sh scripts/release-sign.sh dry-run out/dist`, whose `sign` step calls
  `ssh-keygen -y -P ''` and `ssh-keygen -Y sign -P ''`: `DRY RUN:
  throwaway key, not a release key` (line 12471), `release-sign: signed
  out/dist/SHA256SUMS` (line 12472), `Good "pqcheck-release" signature
  for pqcheck-release with ED25519 key SHA256:SaSe0OZX...` (line 12473).
- Install job 144756209225 (`install (windows-latest)`, image
  `windows-2025-vs2026`):
  - The test server sets `H.extensions_map['.ps1'] =
    'application/octet-stream'` (line 224).
  - Step under `shell: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.EXE`
    (line 251) printed `5.1.26100.33822` (line 257), `Content-Type
    served for install.ps1: application/octet-stream` (line 258) and
    `Invoke-RestMethod returned: System.String` (line 259), then
    `installed D:\a\_temp\bin-ps51\pqcheck.exe` (line 263).
  - Step under `shell: C:\Program Files\PowerShell\7\pwsh.EXE` (line
    284) printed `7.6.10` (line 290), `Content-Type served for
    install.ps1: application/octet-stream` (line 291) and
    `Invoke-RestMethod returned: System.String` (line 292).
  - winget: `Manifest validation succeeded with warnings.` (line 428),
    three `Manifest Warning: The schema header URL does not match the
    expected pattern.` lines (429-431), `manifest files: 3, Manifest
    Warning lines: 3` (line 434), `winget validate exit -1978335192:
    succeeded with only the schema header warning, once per file,
    accepted` (line 435). winget printed no `Manifest Error` line; the one
    match for `Manifest Error` in the log is the step's own script text at
    line 357 (`$out -notmatch 'Manifest Error'`).
- CI job 144752153252 (`check (windows-latest)`, image
  `windows-2025-vs2026`) ran install.ps1 under both `powershell` and
  `pwsh` (`installers` in internal/release/install_test.go): `--- PASS:
  TestInstallRefusesBadRelease/powershell/CRLF_line_ends` (line 775),
  `.../powershell/byte_order_mark` (line 776),
  `.../pwsh/CRLF_line_ends` (line 784), `.../pwsh/byte_order_mark`
  (line 785), `ok github.com/afsharid/pqcheck/internal/release 47.339s`
  (line 861). The test asserts "no single line" or "not a SHA-256",
  "nothing installed", and no target written.

### fix refuses a HOME elsewhere, real ssh (CI run 47285833491, head ee2d216)

CI run <https://github.com/afsharid/pqcheck/actions/runs/47285833491>,
`head_sha` ee2d216d2eb653fee6ace7690a0c296ac4c519c1 (`gh api
repos/afsharid/pqcheck/actions/runs/47285833491`), step "fix refuses a
HOME elsewhere" (the version of the step at ee2d216). Line numbers are
from each job's plain log (`gh api .../actions/jobs/<id>/logs`).

- Job 144882156605, `check (macos-latest)`, conclusion `success`: line
  14041 `pqcheck fix --apply: refused: HOME is
  /Users/runner/work/_temp/elsewhere, but ssh reports the home
  /Users/runner (user config /Users/runner/.ssh/config); ssh takes its
  home from the account database, not from HOME. ...`, line 14042
  `exit code: 1`.
- Job 144882156737, `check (ubuntu-latest)`, conclusion `success`: line
  14023 the same with `/home/runner/work/_temp/elsewhere`, `/home/runner`
  and `/home/runner/.ssh/config`; line 14024 `exit code: 1`.
- Job 144882156227, `check (windows-latest)`, conclusion `failure`: the
  step does not run on Windows (see "Unverified").
- Where the step's directory lands. CI run
  <https://github.com/afsharid/pqcheck/actions/runs/47294154244>,
  `head_sha` 45b1bafbfa5a43485728d94e7ed41e8c99a88d1d, step version
  `other=$(TMPDIR=/tmp mktemp -d)`: job 144909476179, `check
  (macos-latest)`, line 14139 `pqcheck fix --apply: refused: HOME is
  /var/folders/q2/p1t6rgxj5fj32g1dc7dmd49r0000gn/T/tmp.rwjtzAcD2T, ...`;
  job 144909476578, `check (ubuntu-latest)`, line 14117 `... HOME is
  /tmp/tmp.uLWKjoqbzN, ...`. So macOS `mktemp -d` with no template ignored
  `TMPDIR`. `man mktemp` on macOS (Darwin 27.2): "If no arguments are
  passed or if only the -d flag is passed mktemp behaves as if -t tmp was
  supplied", and `-t` uses "_CS_DARWIN_USER_TEMP_DIR configuration
  variable if available", falling back to `TMPDIR` only when it is not.
  With an absolute template the name is under `/tmp`: on macOS
  `TMPDIR=/var/elsewhere mktemp -u -d /tmp/pqcheck-elsewhere.XXXXXX`
  printed `/tmp/pqcheck-elsewhere.TbbLsJ` (`-u` creates nothing); on
  Linux (Docker `golang:1.27`, `--network none`, `TMPDIR=$HOME/tt`) the
  step printed `HOME is /tmp/pqcheck-elsewhere.WhsOkK`, exit 0, and left
  nothing in `/tmp`.

### Absent items (read and observed 2026-12-04, go1.27.4)

Sources:

- `go doc io/fs ErrNotExist` (go1.27.4): `ErrNotExist = errNotExist()
  // "file does not exist"`, beside a separate `ErrPermission`, and
  "Errors returned by file systems can be tested against these errors
  using errors.Is." `go doc os.Stat`: "If there is an error, it will be
  of type *PathError."
- `dpkg-query` on Debian: see "Messaging" (exit 1 and `no packages found
  matching signal-desktop` for a package that is not installed).
- Where each check looks: the sections above for ssh, OpenSSL, age,
  GnuPG, WireGuard, browsers and messaging.
- GnuPG home, `common/homedir.c` at gnupg commit
  [52c687ba](https://github.com/gpg/gnupg/blob/52c687ba11736fe51c461b1e8f9f79370d792365/common/homedir.c)
  (read 2026-12-04): `default_homedir` takes `getenv ("GNUPGHOME")`; on
  Windows, when that is empty, it reads the registry value `HomeDir`
  under `gnupg_registry_dir ()` with `read_w32_registry_string (NULL, …)`
  ("This is deprecated"), and without one `standard_homedir ()`, which is
  `w32_shgetfolderpath (NULL, CSIDL_APPDATA|CSIDL_FLAG_CREATE, …)` plus
  `"\\" my_gnupg_dirname ()` (`gnupg` by default), or `<rootdir>\home`
  for a portable install; elsewhere `my_fixed_default_homedir ()`
  (`~/.gnupg`). `configure.ac` at the same commit:
  `AC_DEFINE_UNQUOTED(GNUPG_REGISTRY_DIR, "Software\\\\GNU\\\\GnuPG", …)`;
  `gnupg_registry_dir` replaces its last part only when a valid
  `gpgconf.ctl` names another `gnupg`. libgpg-error `src/w32-reg.c` at
  commit
  [79418698](https://github.com/gpg/libgpg-error/blob/79418698dab3e5aabf73b762426d15903d69bdda/src/w32-reg.c):
  "A NULL for root is an alias for HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE
  in turn", also for a missing value ("Try to fallback to HKLM also for a
  missing value"), opened with `KEY_READ` in the caller's own registry
  view. Microsoft,
  [Registry Redirector](https://learn.microsoft.com/en-us/windows/win32/winprog64/registry-redirector):
  "HKEY_LOCAL_MACHINE\Software is redirected to
  HKEY_LOCAL_MACHINE\Software\Wow6432Node" for 32-bit programs;
  [Registry Keys Affected by WOW64](https://learn.microsoft.com/en-us/windows/win32/winprog64/shared-registry-keys):
  `HKEY_CURRENT_USER\SOFTWARE` is "Shared". So pqcheck reads `HomeDir`
  under `HKCU\Software\GNU\GnuPG`, `HKLM\SOFTWARE\GNU\GnuPG` and
  `HKLM\SOFTWARE\WOW6432Node\GNU\GnuPG`, the last for a 32-bit gpg.
- WireGuard on Linux: `/etc/wireguard` from wg-quick(8) and
  `/run/wireguard`, `/var/run/wireguard` from `src/ipc-uapi-unix.h` (both
  in "WireGuard" above). Linux
  [`drivers/net/wireguard/device.c`](https://github.com/torvalds/linux/blob/v6.12/drivers/net/wireguard/device.c)
  at v6.12 (SHA-256
  `e853dcb1c31b0fb95766d68eabab2273cde9c4cc84a6bc85c08dafe2e7b39ba6`),
  line 272 `static const struct device_type device_type = { .name =
  KBUILD_MODNAME };` and line 300 `SET_NETDEV_DEVTYPE(dev,
  &device_type);`, with `wireguard-y := main.o` in its `Makefile`;
  `drivers/base/core.c` line 2662 `add_uevent_var(env, "DEVTYPE=%s",
  dev->type->name);`. Observed in Docker (`pq-wg`, Debian bookworm,
  kernel `7.2.12-orbstack`, `--network none --cap-add NET_ADMIN`): after
  `ip link add wg9 type wireguard`, `/sys/class/net/wg9/uevent` held
  `DEVTYPE=wireguard`, `INTERFACE=wg9`, `IFINDEX=2`; `lo` had no
  `DEVTYPE` line. A test binary of internal/wgcheck run there gave
  `noLinuxWG=true` with `/etc/wireguard` and `/run/wireguard` removed,
  `false` with wg9 present and `true` again after `ip link del wg9`.
  No place was dropped for lack of a source.
- Signal Desktop's executable is `signal-desktop`: the apt index
  `https://updates.signal.org/desktop/apt/dists/xenial/main/Contents-amd64`
  (fetched 2026-12-04, Release `Date: Thu, 03 Dec 2026 03:33:36 +0000`,
  SHA-256
  `de8f67f57db983c8124ae3aa77f320768416dac27537d933be09dc3af3ce81c3`)
  lists `opt/Signal/signal-desktop` in package `signal-desktop` and no
  file under `usr/bin/`.

Rule (AGENTS.md, "Evidence rule"): an `unknown` finding sets `Absent`
only on a positive observation that the item is not installed, and an
absent item does not count toward the exit code. `machine.Missing` is
that observation for one path: `errors.Is(err, fs.ErrNotExist)` from
`os.Stat`; a permission error or any other error is not. A name is
absent from PATH (`machine.AbsentOnPath`) only when PATH is non-empty,
every entry is absolute (`machine.IsAbs`: on Windows a drive path only)
and the name (with `.exe` on Windows) is Missing in every entry. An empty
or relative entry, an unset variable, a skipped place or a failed command
keeps the finding counted.
Per check:
- ssh: no client found in the PATH and the fixed client places (on
  Windows only with `SystemRoot` and `ProgramFiles` set).
- openssl: no `openssl` on PATH.
- age: no `age` on PATH, and each identity location either has no
  variable and no default (`errNotSet`) or names a file that is Missing.
  A location that cannot be resolved (empty or relative home, relative or
  network variable), a file that cannot be read, an encrypted or PEM file,
  a file with no identity and a file with identities all keep it counted.
  Recipients and encrypted data files are not looked at.
- gpg: no `gpg` and no `gpg2` on PATH, and the GnuPG home Missing (stat
  of the home itself, nothing inside it is read): `$GNUPGHOME` when set;
  otherwise `~/.gnupg` under an absolute home; on Windows
  `%APPDATA%\gnupg`, and only when the registry reader returned "does not
  exist" for `HomeDir` under each of the three keys above. A home that is
  unset, relative or a network path, a stat or registry error other than
  "does not exist", or no registry reader keeps it counted.
- wg: no `wg` on PATH; on macOS `/Applications/WireGuard.app` Missing; on
  Windows `%ProgramFiles%\WireGuard` Missing under an absolute
  `ProgramFiles`; on Linux `/etc/wireguard`, `/run/wireguard` and
  `/var/run/wireguard` Missing (stat only, never listed), and
  `/sys/class/net` listed without error with no `<interface>/uevent`
  holding the line `DEVTYPE=wireguard` (a `uevent` that does not exist is
  skipped; any other read error keeps it counted). On any other system
  never: pqcheck knows no install places there.
- browsers: never. No browser in the known places is the absence of a
  whole class, and a browser outside them (or Safari on macOS) is not
  ruled out, so `browser.none` always counts.
- Signal on Linux: dpkg-query exit 0 or 1 with no `ii` line, or no
  dpkg-query (Missing); `/snap/signal-desktop/current/meta/snap.yaml` and
  both Flatpak directories Missing under an absolute home; and no
  `signal-desktop` on PATH. On macOS and Windows: every place looked at
  Missing.
- iMessage: Messages.app Missing.
- Disk encryption: never.
`verify` never sets `Absent`.

### Go `os/signal` (checked 2026-12-04, `go doc os/signal`, go1.27.4 darwin/arm64)

- SIGPIPE: "If the program has not called Notify to receive SIGPIPE
  signals ... A write to a broken pipe on file descriptors 1 or 2 (standard
  output or standard error) will cause the program to exit with a SIGPIPE
  signal." and "If the program has called Notify to receive SIGPIPE
  signals, the file descriptor number does not matter. The SIGPIPE signal
  will be delivered to the Notify channel, and the write will fail with a
  syscall.EPIPE error." Observed: before `catchSIGPIPE`, a `pqcheck audit`
  child whose stdout was a closed pipe died with `signal: broken pipe`
  (`TestClosedStdoutExitCodes`, commit bb4d605).
- Default: "A SIGHUP, SIGINT, or SIGTERM signal causes the program to
  exit." Observed: a `fix --apply` child sent each of them while its FAKE
  ssh waited in confirm died with `signal: interrupt`, `terminated` and
  `hangup`, the written config left in place (`TestApplySignalDuringConfirm`,
  commit bb4d605).
- Windows: "If Notify is called for os.Interrupt, ^C or ^BREAK will cause
  os.Interrupt to be sent on the channel, and the program will not exit.
  os.Interrupt is the only signal that can be used on Windows." and "if
  Notify is called, and Windows sends CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT or
  CTRL_SHUTDOWN_EVENT to the process, Notify will return syscall.SIGTERM.
  ... the process will still get terminated unless it exits. But receiving
  syscall.SIGTERM will give the process an opportunity to clean up before
  termination." pqcheck therefore catches `os.Interrupt` and
  `syscall.SIGTERM` on Windows, and `SIGHUP` too elsewhere.
- Caught versus ignored across exec: `runtime/signal_unix.go`,
  `clearSignalHandlers`, "clears all signal handlers that are not ignored
  back to the default. This is called by the child after a fork". A
  signal set to `SIG_IGN` with `signal.Ignore` therefore stays ignored in
  the ssh pqcheck starts; one caught with `signal.Notify` is reset. pqcheck
  uses Notify for SIGPIPE.

### Sticky bit on a directory (read and run 2026-12-04)

The Open Group Base Specifications Issue 8 (IEEE Std 1003.1-2024):
`sys/stat.h` gives `S_ISVTX` "On directories, restricted deletion flag"
(https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/sys_stat.h.html).
XBD 4.5 "Directory Protection"
(https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap04.html)
limits, in a writable directory with `S_ISVTX` set, removing or renaming
a file to a process whose effective user ID owns the file or the
directory, or that has appropriate privileges; `rename()` lists the
`[EPERM]`/`[EACCES]` error for it
(https://pubs.opengroup.org/onlinepubs/9799919799/functions/rename.html).
Neither restricts creating a new name. Run in Docker (`--network none`,
`buildpack-deps:bookworm-scm`, Linux), as root then as `nobody`:

```sh
docker run --rm --network none buildpack-deps:bookworm-scm sh -c 'mkdir -m 1777 /d; echo a > /d/config; stat -c "%a %U %n" /d /d/config; su nobody -s /bin/sh -c "echo b > /d/record.json && echo created: \$(stat -c \"%U %n\" /d/record.json); mv /d/config /d/x; echo mv exit \$?; rm -f /d/config; echo rm exit \$?"'
```

```text
1777 root /d
644 root /d/config
created: nobody /d/record.json
mv: cannot move '/d/config' to '/d/x': Operation not permitted
mv exit 1
rm: cannot remove '/d/config': Operation not permitted
rm exit 1
```

So a `.ssh` or `pqcheck-backup` with mode 1777 still lets another user
create a missing config, backup or undo record there; `fix` refuses it
(README, "`fix`").

### `ReplaceFileW` (read 2026-12-04)

Microsoft, "ReplaceFileW function (winbase.h)",
https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-replacefilew
(`ms.date` 2018-12-05, `updated_at` 2025-07-01; accessed 2026-12-04).
`internal/sshcheck/replace_windows.go` calls it with a backup name and
`dwReplaceFlags` 0.

- Replaced file: "This file is opened with the GENERIC_READ, DELETE, and
  SYNCHRONIZE access rights. The sharing mode is FILE_SHARE_READ |
  FILE_SHARE_WRITE | FILE_SHARE_DELETE." "The caller must have write
  access to the file to be replaced."
- Flags: `REPLACEFILE_WRITE_THROUGH` "This value is not supported."
  `REPLACEFILE_IGNORE_MERGE_ERRORS` and `REPLACEFILE_IGNORE_ACL_ERRORS`:
  with them and without `WRITE_DAC` access "the function succeeds but the
  ACLs are not preserved". pqcheck sets neither.
- `ERROR_UNABLE_TO_MOVE_REPLACEMENT` (1176): "If lpBackupFileName was
  specified, the replaced and replacement files retain their original file
  names. Otherwise, the replaced file no longer exists". So pqcheck always
  passes a backup name.
- `ERROR_UNABLE_TO_MOVE_REPLACEMENT_2` (1177): "The file to be replaced
  still exists with a different name. If lpBackupFileName is specified, it
  will be the name of the replaced file." pqcheck links it back to the
  config's name (`putBackOld`).
- `ERROR_UNABLE_TO_REMOVE_REPLACED` (1175): "The replaced and replacement
  files retain their original file names." Any other error: "the replaced
  and replacement files will retain their original file names".
- Preserved from the original: "Creation time", "Short file name",
  "Object identifier", "DACLs", "Security resource attributes",
  "Encryption", "Compression", "Named streams not already in the
  replacement file". The owner is not in the list.
- "The resulting file has the same file ID as the replacement file." "The
  backup file, replaced file, and replacement file must all reside on the
  same volume." The page does not say the replacement is atomic.

The `in_place/symlink` and `in_place/hard_link` subtests of
`TestFixFakeSwapBeforeReplace` and `TestFixFakeUndoSwapBeforeReplace`
(CI job 144532355144, above) are now `windows/symlink` and
`windows/hard_link`: they run the `ReplaceFileW` write style, on Windows
the real call and elsewhere the stand-in of `replace_other.go`. The
`this_system` subtests are unchanged; on Windows they now run the same
style as `windows`.

### GitHub Actions environments and plans (read 2026-12-04)

Primary sources: `docs.github.com` (backing `github/docs` commit
`c6821311120f69980bf7a6964d116d7bb11eb68d`), `cli.github.com`, and `cli/cli`
tag `v2.106.1` (commit `9171e63e7e6028db976bd064d9f65ce62c93d2ff`).

- Public vs. private repository plan gating for personal accounts (and
  organizations where noted):
  - "Environments, environment secrets, and deployment protection rules are
    available in public repositories for all current GitHub plans." "For access
    to environments, environment secrets, and deployment branches in private or
    internal repositories, you must use GitHub Pro, GitHub Team, or GitHub
    Enterprise."
    https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments
    (source:
    https://github.com/github/docs/blob/c6821311120f69980bf7a6964d116d7bb11eb68d/data/reusables/gated-features/environments.md#L1)
  - "Users with GitHub Free plans can only configure environments for public
    repositories. If you convert a repository from public to private, any
    configured protection rules or environment secrets will be ignored, and you
    will not be able to configure any environments." "Creation of an
    environment in a private repository is available to organizations with
    GitHub Team and users with GitHub Pro."
    (source:
    https://github.com/github/docs/blob/c6821311120f69980bf7a6964d116d7bb11eb68d/content/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments.md#L32-L48)
  - Environment secrets: "If you are using GitHub Free, environment secrets are
    only available in public repositories. For access to environment secrets in
    private or internal repositories, you must use GitHub Pro, GitHub Team, or
    GitHub Enterprise."
    https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments#environment-secrets
    (source:
    https://github.com/github/docs/blob/c6821311120f69980bf7a6964d116d7bb11eb68d/content/actions/reference/workflows-and-actions/deployments-and-environments.md#L108)
  - Deployment branches and tags: "Deployment branches and tags are available
    for all public repositories. For users on GitHub Pro or GitHub Team plans,
    deployment branches and tags are also available for private repositories."
    https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments#deployment-branches-and-tags
    (source:
    https://github.com/github/docs/blob/c6821311120f69980bf7a6964d116d7bb11eb68d/content/actions/reference/workflows-and-actions/deployments-and-environments.md#L69)
  - Required reviewers (and its `Prevent self-review` sub-option), wait timers,
    allowing administrators to bypass protection rules, and custom deployment
    protection rules are documented as public-only on GitHub Free, GitHub Pro,
    and GitHub Team:
    - "If you are on a GitHub Free, GitHub Pro, or GitHub Team plan, required
      reviewers are only available for public repositories." (L35)
    - "You also have the option to prevent self-reviews for deployments to
      protected environments." (L28, under Required reviewers)
    - "If you are on a GitHub Free, GitHub Pro, or GitHub Team plan, wait
      timers are only available for public repositories." (L46)
    - "Allowing administrators to bypass protection rules is only available for
      public repositories for users on GitHub Free, GitHub Pro, and GitHub Team
      plans." (L82)
    - "Custom deployment protection rules are only available for public
      repositories for users on GitHub Free, GitHub Pro, and GitHub Team
      plans." (L97)
    https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments
    (source:
    https://github.com/github/docs/blob/c6821311120f69980bf7a6964d116d7bb11eb68d/content/actions/reference/workflows-and-actions/deployments-and-environments.md#L24-L99)
- Deployment branch and tag pattern matching:
  - "The deployment branch or tag rule is matched against the `GITHUB_REF` of
    the workflow run." "Wildcard characters will not match `/`, to match
    branches or tags that begin with `release/` and contain an additional
    single slash, use `release/*/*`. For more information about syntax options
    for deployment branches, see the Ruby `File.fnmatch` documentation."
    "Name patterns must be configured for branches or tags individually."
    (source:
    https://github.com/github/docs/blob/c6821311120f69980bf7a6964d116d7bb11eb68d/content/actions/reference/workflows-and-actions/deployments-and-environments.md#L62-L64
    and
    https://github.com/github/docs/blob/c6821311120f69980bf7a6964d116d7bb11eb68d/data/reusables/actions/branch-and-tag-deployment-rules-configuration.md#L1-L2)
- Auto-creation of a referenced environment:
  - "Running a workflow that references an environment that does not exist will
    create an environment with the referenced name. If the environment is
    created from running implicit page builds (for example, from a branch or
    folder source), the source branch will be added as a protection rule to the
    environment. Otherwise, the newly created environment will not have any
    protection rules or secrets configured. Anyone that can edit workflows in
    the repository can create environments via a workflow file, but only
    repository admins can configure the environment."
    "To configure an environment in a personal account repository, you must be
    the repository owner. To configure an environment in an organization
    repository, you must have `admin` access."
    (source:
    https://github.com/github/docs/blob/c6821311120f69980bf7a6964d116d7bb11eb68d/content/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments.md#L95
    and
    https://github.com/github/docs/blob/c6821311120f69980bf7a6964d116d7bb11eb68d/data/reusables/actions/permissions-statement-environment.md#L1)
- Secrets access and precedence with `environment:`:
  - A workflow can access up to 100 repository secrets (read when the workflow
    run is queued) and, for jobs referencing an environment, up to 100
    environment secrets (read when the job referencing the environment starts).
  - "If a secret with the same name exists at multiple levels, the secret at
    the lowest level takes precedence. For example, if an organization-level
    secret has the same name as a repository-level secret, then the
    repository-level secret takes precedence. Similarly, if an organization,
    repository, and environment all have a secret with the same name, the
    environment-level secret takes precedence."
    https://docs.github.com/en/actions/reference/security/secrets
    (source:
    https://github.com/github/docs/blob/c6821311120f69980bf7a6964d116d7bb11eb68d/content/actions/reference/security/secrets.md#L25-L41
    and
    https://github.com/github/docs/blob/c6821311120f69980bf7a6964d116d7bb11eb68d/data/reusables/codespaces/secret-precedence.md#L1)
- REST API endpoints and `gh secret set --env` (read 2026-12-04):
  - `PUT /repos/{owner}/{repo}/environments/{environment_name}` accepts
    `wait_timer`, `prevent_self_review` (`boolean`), `reviewers` (array of
    `{type: "User"|"Team", id: integer}` or `null`), and
    `deployment_branch_policy` (`{protected_branches, custom_branch_policies}`
    with opposite booleans, or `null`). Requires `repo` scope (classic PAT /
    OAuth) or `"Administration"` repository permissions (`access: write`).
    https://docs.github.com/en/rest/deployments/environments#create-or-update-an-environment
  - `POST /repos/{owner}/{repo}/environments/{environment_name}/deployment-branch-policies`
    requires `deployment_branch_policy.custom_branch_policies: true` on the
    environment; accepts `name` (`string`, required; wildcards do not match
    `/`) and `type` (`"branch"` or `"tag"`). Requires `repo` scope (classic PAT
    / OAuth) or `"Administration"` repository permissions (`access: write`).
    https://docs.github.com/en/rest/deployments/branch-policies#create-a-deployment-branch-policy
  - `gh secret set <secret-name> --env <environment>` sets a deployment
    environment secret. `cli/cli` tag `v2.106.1` (commit
    `9171e63e7e6028db976bd064d9f65ce62c93d2ff`), `pkg/cmd/secret/set/set.go`
    L190:
    ``cmd.Flags().StringVarP(&opts.EnvName, "env", "e", "", "Set deployment `environment` secret")``
    https://cli.github.com/manual/gh_secret_set
    (source:
    https://github.com/cli/cli/blob/9171e63e7e6028db976bd064d9f65ce62c93d2ff/pkg/cmd/secret/set/set.go#L190).
    The backing REST endpoint
    `PUT /repos/{owner}/{repo}/environments/{environment_name}/secrets/{secret_name}`
    requires collaborator access plus `repo` scope (classic PAT / OAuth) or
    `"Environments"` repository permissions (`access: write`).
    https://docs.github.com/en/rest/actions/secrets#create-or-update-an-environment-secret
  - Fine-grained PAT permission mappings above verified in `github/docs` commit
    `c6821311120f69980bf7a6964d116d7bb11eb68d`,
    `src/github-apps/data/fpt-2026-03-10/fine-grained-pat-permissions.json`
    (`administration`: `put /repos/{owner}/{repo}/environments/{environment_name}`
    and
    `post /repos/{owner}/{repo}/environments/{environment_name}/deployment-branch-policies`
    with `access: write`; `environments`:
    `put /repos/{owner}/{repo}/environments/{environment_name}/secrets/{secret_name}`
    with `access: write`):
    https://github.com/github/docs/blob/c6821311120f69980bf7a6964d116d7bb11eb68d/src/github-apps/data/fpt-2026-03-10/fine-grained-pat-permissions.json

### Release workflow inputs (read 2026-12-04)

- `gh release create -p, --prerelease`: "Mark the release as a
  prerelease". `cli/cli` tag `v2.106.1`,
  `pkg/cmd/release/create/create.go` L213:
  ``cmd.Flags().BoolVarP(&opts.Prerelease, "prerelease", "p", false, "Mark the release as a prerelease")``
  https://github.com/cli/cli/blob/v2.106.1/pkg/cmd/release/create/create.go#L213
  and https://cli.github.com/manual/gh_release_create
- `gh release view --json` offers the fields `isDraft` and `isPrerelease`
  (`cli/cli` tag `v2.106.1`, `pkg/cmd/release/shared/fetch.go` L31-L32;
  they hold the API's `draft` and `prerelease`, L50-L51):
  https://github.com/cli/cli/blob/v2.106.1/pkg/cmd/release/shared/fetch.go#L25-L51
- actions/checkout v4.4.0 (commit
  11d5960a326750d5838078e36cf38b85af677262), `action.yml` L52-L54 and
  L74-L76: `persist-credentials` "Whether to configure the token or SSH
  key with the local git config", `default: true`; `fetch-depth` "Number
  of commits to fetch. 0 indicates all history for all branches and
  tags.", `default: 1`. README L9: "The auth token is persisted in the
  local git config. [...] Set `persist-credentials: false` to opt-out."
  `src/git-source-provider.ts` L172-L178: with `fetchDepth <= 0` it fetches
  `refHelper.getRefSpecForAllHistory`, which is (`src/ref-helper.ts` L69-L70)
  `['+refs/heads/*:refs/remotes/origin/*', tagsRefSpec]`, so `origin/main`
  exists in such a checkout whatever ref triggered the run.
  https://github.com/actions/checkout/blob/11d5960a326750d5838078e36cf38b85af677262/action.yml#L52-L76
  https://github.com/actions/checkout/blob/11d5960a326750d5838078e36cf38b85af677262/src/ref-helper.ts#L69-L70
- actions/setup-go v5.6.0 (commit
  40f1582b2485089dde7abd97c1529aa768e1baff), `action.yml` L15-L17:
  `cache`, "Used to specify whether caching is needed.", `default: true`.
  https://github.com/actions/setup-go/blob/40f1582b2485089dde7abd97c1529aa768e1baff/action.yml#L15-L17
- `gh secret delete <secret-name>` with `-e, --env` "Delete a secret for
  an environment"; without it, the repository secret (`cli/cli` tag
  `v2.106.1`, `pkg/cmd/secret/delete/delete.go` L40, L83).
  https://github.com/cli/cli/blob/v2.106.1/pkg/cmd/secret/delete/delete.go#L40-L84
- `gh api`: `-X, --method` (default `GET`), `-f, --raw-field`, `-F,
  --field`, `--input <file>` ("use "-" to read from standard input")
  (`cli/cli` tag `v2.106.1`, `pkg/cmd/api/api.go` L299-L307).
  https://github.com/cli/cli/blob/v2.106.1/pkg/cmd/api/api.go#L299-L307

## Unverified

Check each before relying on it.

- For a host name with several addresses, ssh tries them in the order
  `getaddrinfo` returns and handshakes with the first that connects; Go's
  dialer has its own order and fallback. pqcheck's one handshake may reach
  another address than ssh does; not observed.

- Git for Windows' mount table: the config scan (`localPath`) reads a
  config path below `/etc/ssh/` as `<root>\etc\ssh\...` (before review 1
  the same held for known_hosts paths, `knownHostsPath` — deleted).
  An edited `/etc/fstab` that mounts
  `/etc` (or `/etc/ssh`) elsewhere would make ssh read another file than
  pqcheck does; not checked on Windows, and pqcheck does not read the
  mount table. Which directories besides `/`, `/tmp` and the drives the
  default installation mounts was not read either.

- An environment's deployment tag rule `v*`: whether it matches a tag
  push of `v0.1.0`. GitHub says the rule "is matched against the
  `GITHUB_REF`" (for a tag `refs/tags/v0.1.0`) and that wildcards do not
  match `/` (section "GitHub Actions environments and plans"); its own
  examples use tag names. Not observed; RELEASING.md asks for a candidate
  tag first.
- A job with `environment: release` in a private repository on GitHub
  Free, where environments cannot be configured: not observed whether the
  job runs (without environment secrets) or fails at once. Also not
  observed: whether a job that is skipped by its `if:` creates the
  environment it names (the docs speak of "running a workflow that
  references an environment").
- On a tag push, whether `GITHUB_SHA` is the tag object or the commit for
  an annotated tag: not looked up. `scripts/release-ancestor.sh` resolves
  its argument with `^{commit}`, so both work.

- `ReplaceFileW` on a config with the read-only attribute, and on one
  another process holds open without `FILE_SHARE_DELETE`: expected to
  fail (the page asks for write access and opens the file with delete
  sharing), not yet run. pqcheck refuses a read-only config before the
  call, and `TestFixFakeReadOnlyWindows` and
  `TestFixFakeTargetOpenWindows` expect "not written"; they run on the
  Windows CI job only.
- Whether `ReplaceFileW` can leave the config half written when the
  machine loses power: not documented either way.

- Win32-OpenSSH accepts `-F none` and gives its built-in default on the
  Windows Server 2025 image (run 47161915989, above); other Windows builds
  are not checked.
- The first OpenSSH release that accepts a `^` prefix in `KexAlgorithms`
  was not looked up. `fix` writes `^…` only when the line had no prefix
  (new line) or already had `^`, and a client that refuses it fails the
  check after the write, which rolls the change back.

- Windows: the path form Win32-OpenSSH uses in `Reading configuration
  data` for a user config (`C:\…` or `C:/…`) and for its system file
  (`__PROGRAMDATA__` or resolved). Git's ssh logs `/d/…` (run
  47161915989, inferred from pqcheck's mapping, above).
- Git for Windows' ssh: why, started directly from Git's bash with
  `HOME=D:/a/…`, it read no user config and expanded `~` to
  `/c/Users/runneradmin` (run 47161915989), while started by pqcheck with
  the same `HOME` it read `/d/a/…/.ssh/config`. pqcheck asks ssh, so its
  answer follows what ssh does in either case.

- Windows system directories (`fix`'s home rule,
  `internal/sshcheck/systemroots_windows.go`): the environment variables
  `SystemRoot`, `windir`, `ProgramData`, `ALLUSERSPROFILE`, `ProgramFiles`,
  `ProgramFiles(x86)`, `ProgramW6432`, and the registry values
  `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` `SystemRoot`,
  `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion` `ProgramFilesDir`,
  `ProgramFilesDir (x86)` and `ProgramW6432Dir`, and
  `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`
  `ProgramData` (taken to be `REG_EXPAND_SZ`, such as
  `%SystemDrive%\ProgramData`). Names from memory of Windows, no primary
  source read; a missing value only shrinks the union. Seen on the
  `windows-2025-vs2026` image only (job 144475595049, above); other
  Windows versions and machines with relocated folders are not checked.
- Windows: whether the in-place write keeps an ACL with inherited entries,
  deny entries or an owner other than the user; job 144475595049 shows
  one explicit ACL only.
- `audit` looks at each ssh config path with `os.Stat` and opens only a
  regular file or the null device (`regfile.Open`, `openConfig`), so a
  FIFO, device or directory gives `unknown` without being opened. On
  unix `regfile_unix.go` opens with `O_NONBLOCK`
  (`internal/regfile/regfile_unix_test.go` `TestSwappedToFIFO`), and the
  unchanged check re-reads through `openConfig` too
  (`TestUnchangedRefusesFIFO`), so a FIFO swapped in after the stat is
  refused, not blocked on. On non-unix builds there is no `O_NONBLOCK`
  (`regfile_other.go`) and that window stays open, untested.
- Windows, outside the test hooks: whether `pinFile` refuses a file
  replaced by a real concurrent process (the swaps of job 144532355144,
  above, are made by the test hooks `beforeReplace` and `pinOpen` at fixed
  points), and the round 4 checks on Windows versions other than the
  `windows-2025-vs2026` image (Windows 11 included).
- Known limits of the Windows system-root rule (`inSystemTree`,
  `winNorm`), recorded by `TestSystemTreeKnownLimits` and not changed:
  a home given as a loopback administrative share (`\\localhost\C$\Windows`,
  `\\127.0.0.1\C$\Windows`, `\\?\UNC\localhost\C$\Windows`) is not in
  the root `C:\Windows`; Microsoft's own example uses such a share for a
  local file (above), but what it resolves to on a given machine was not
  observed. `winNorm` drops an element `.. ` or `...` (it trims trailing
  periods and spaces to nothing), so `C:\Users\me\...\Windows` becomes
  `c:/users/me/windows`; Microsoft says a segment of three or more periods
  is a valid name, and whether Windows treats a middle `.. ` as `..` was
  not checked. If it does, `C:\Users\.. \.. \Windows` would name
  `C:\Windows` while pqcheck places it under `C:\Users`.
- What a real partial in-place write does (a full disk, a lock, a
  failing close). The code writes the old bytes back, reads them back, and
  exits 3 unless they read back the same; a close failure after the write
  is exit 3. `TestFixFakeInPlaceFailures` checks this on every system with
  failures injected through a hook (`inPlaceOps`), not with a real disk.
- Windows 11: which OpenSSH version ships in-box, and whether it offers
  `mlkem768x25519-sha256`. Microsoft does not publish the version string (no
  primary source found), no Windows 11 machine was available, and CI shows
  the Windows Server 2025 image only (`OpenSSH_for_Windows_9.5p2`, above).
  User reports such as Win32-OpenSSH issue 2460 are not primary sources.
- Linux: default OpenSSL versions per distribution. Not looked up this round.
- openSUSE Leap 16.1: whether `openssh-clients` includes the crypto-policies
  back end in `ssh_config`. Its package sources on build.opensuse.org were not
  reachable to the researcher (HTTP 403), and pqcheck did not check them.
- RHEL point releases other than 9.8 and 10.0/10.1, and exact RHEL RPM
  releases: RHEL repositories need a subscription; CentOS Stream specs are
  used as proxies above.
- age: which kind of key a plugin identity (`AGE-PLUGIN-…`) holds; the
  v1.3.0 notes say hybrid identities can be converted for
  `age-plugin-pq`, so a plugin line may be post-quantum or not, and
  pqcheck reports it `unknown`. rage's file handling was not read. The
  SSH keys SOPS tries (`~/.ssh/id_ed25519`, `~/.ssh/id_rsa`) are not
  looked at, so an X25519-only SOPS setup through them is not seen;
  whether they should block `protected` is open for the owner.
- GnuPG: the RFC 9980 algorithms (IDs 35-40) were not observed in a
  listing (2.5.22 predates `--allow-9980`); GnuPG 2.3, 2.6 and later,
  Gpg4win and GPG Suite (macOS) were not observed and get `unknown`. Whether
  upstream 2.4.1 and later builds (not Debian's) turn on keyboxd for a new
  `~/.gnupg` was read in NEWS, not observed. Keys on a smartcard count as
  own when their stub file exists, which was not observed.
- Browser version locations not yet seen on a real machine: the
  `BLBeacon` `version` values of Chrome and Edge (Edge's value names are
  inherited from Chromium, no Microsoft source), Chrome and Edge under
  `HKCU` or `%LOCALAPPDATA%`, the Brave, Chromium, Opera and Vivaldi Windows
  paths, the Flatpak path `files/lib/firefox/application.ini` (Flatpak's own
  `metadata` file has no version key), `/opt/firefox` and
  `/usr/lib64/firefox`, and snap paths. Seen on the `windows-2025-vs2026`
  image only (run 47134905773, above): Chrome's and Edge's
  `HKLM\SOFTWARE\WOW6432Node\…\Clients\{GUID}` `pv`, Firefox's
  `HKLM\SOFTWARE\Mozilla\Mozilla Firefox` `CurrentVersion`, and the
  version-named directories under `C:\Program Files\Google\Chrome\Application`
  and `C:\Program Files (x86)\Microsoft\Edge\Application`.
- Whether Brave, Chromium, Opera and Vivaldi keep Chromium's default
  `X25519MLKEM768`. No primary source read; pqcheck reports them `unknown`.
- Whether enterprise policies, `about:config` or `chrome://flags` turn the
  default off on a given machine. pqcheck reads none of them; browser
  results at or above the threshold stay `unknown`.
- The first Signal Desktop version with PQXDH, and whether a given chat
  uses it. No primary source read names a version; the threshold table is
  empty and pqcheck reports Signal `unknown`. Whether a given iMessage
  conversation uses PQ3, and whether Apple's later releases change the
  macOS 14.4 threshold.
- Where Signal Desktop is installed when not by the deb, the snap, a
  Flatpak or the per-user NSIS installer (AppImage, a `/D=` directory, a
  non-default UserProgramFiles), its Windows uninstall registry key, and
  whether the installed release used the electron-builder rules read on
  the main branch, and who publishes the Snap and Flatpak packages.
  A Signal Desktop installed in such a place (an AppImage, say) and not
  on PATH as `signal-desktop` is reported absent, so it does not count
  toward exit 4. Its finding is `unknown` either way. Whether the deb's
  maintainer scripts link `/usr/bin/signal-desktop` was not checked (its
  file list has nothing under `usr/bin/`).
- GnuPG on Windows: the absent rule is covered by unit tests with a fake
  registry reader only; no Windows runner observed it. Not handled: a
  portable install or a `gpgconf.ctl` that renames the registry key or the
  home, and a `CSIDL_APPDATA` folder that differs from `%APPDATA%`
  (pqcheck reads the variable, GnuPG asks the shell). Reading the 32-bit
  view at its physical path `WOW6432Node` is what Microsoft calls
  reserved; a change there would show as a read error or a value, which
  keeps the finding counted, or as "does not exist" while a value exists,
  which would not.
- The environment home rule of `fix` on Windows (HOME, else USERPROFILE,
  against the home Win32-OpenSSH or Git's ssh reports) is covered by unit
  tests with a fake ssh and `scanGOOS` only; the CI step with the real ssh
  runs on macOS and Linux, not on Windows.
- WireGuard on Linux with a wireguard-tools build whose `RUNSTATEDIR` is
  neither `/run` nor `/var/run`, and a wireguard-go interface whose socket
  lies elsewhere: not looked for.
- The registry value `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`
  `SystemRoot`: its name, REG_SZ type and `C:\Windows` value were observed
  on one runner image only (run 47214958555, "Disk encryption: Windows
  BitLocker"); other Windows versions and images are not observed, and no
  Microsoft primary document was read. A value that is missing, of another
  type or unreadable has not been seen on a real system; then
  `disk.bitlocker` is `unknown` and does not run manage-bde.
- `manage-bde -status` on an encrypted volume: the strings `Protection On`
  and `Fully Encrypted` have not been observed (only `Protection Off` and
  `Fully Decrypted`, run 47197062702), nor the byte encoding pqcheck
  receives, nor its failure without an administrator token.
- Whether `fdesetup status` writes any file outside the HOME it is given,
  and its output while FileVault is converting. On and Off were observed
  (this Mac; run 47197062702), and only a HOME listing was compared; macOS
  cannot be run in Docker.
- `disk.luks` finds the root device under `/sys/class/block` rather than
  `/sys/dev/block/<major>:<minor>`; both are documented sysfs ABI, the
  first was observed in the container above.
- btrfs: the target of a `btrfs replace` that is still running was not
  observed. Whether it is listed under `/sys/fs/btrfs/<uuid>/devices` and
  `devinfo/`, and so whether `disk.luks` counts it, is not known. A seed
  device was observed (see "btrfs members"); only a seed+sprout pair
  made at runtime and remounted, and one mounted fresh, were seen.
- Network storage that looks local. A drive letter mapped to a share
  (`Z:\`), a folder redirected to a server, and Unix network mounts (NFS,
  SMB, sshfs) pass the path rule above. pqcheck opens no socket itself,
  but reading such a path makes the operating system contact the server;
  the same holds when the home directory itself is on the network.
  pqcheck does not read the mount table or the drive type to tell.
- WireGuard: `vpn.wireguard` was observed only with Linux kernel
  interfaces, a Python stand-in for a userspace interface, and
  wireguard-tools v1.0.20210914. `wg show` and `wg show interfaces` with
  real wireguard-go (macOS, BSD), the socket directory's owner and mode
  there, and WireGuard for Windows' `wg.exe` (named pipes; the socket
  directory rule is skipped on Windows) were not observed. A partly
  readable set on Windows is covered only by the name cross-check, tested
  with made-up output.
  Whether a PSK was made and shared securely, Rosenpass, and vendor apps
  (such as the WireGuard apps for macOS and Windows without `wg` on PATH,
  or commercial VPN clients) are not judged.

- Whether the local-tap formula installs in Homebrew's default API mode
  (the mode a user's `brew install` uses). The second run installed it
  without the workflow tapping homebrew/core, but its log does not show
  whether the runner sets `HOMEBREW_NO_INSTALL_FROM_API` or has a
  homebrew/core tap.
- Whether `winget install --manifest` needs `LocalManifestFiles`: the
  second run enabled it before the install that succeeded; an install
  without it was not tried.
- `release-sign.sh` refusing a key with a passphrase on a GitHub
  runner. The third run (see "Release and CI workflows, third run")
  signed with an empty-passphrase key through `-P ''` on ubuntu-26.04;
  the refusal itself was seen only on this Mac and in Docker. No CI step
  gives it a key with a passphrase.
- Why `winget validate` v1.11.510 warns about the 1.28.0 schema header.
  Its `ManifestCommon.h` names 1.10.0 as the newest manifest version
  (see "Packaging"), which fits, but the warning's source line was not
  read. The manifests now use `ManifestVersion: 1.12.0`, still newer than
  1.10.0; whether v1.11.510 warns the same way about 1.12.0 has not been
  observed.
- Why Windows PowerShell 5.1 started from pwsh did not find
  `Get-FileHash`. The likely cause, not confirmed: the child inherits
  PowerShell 7's `PSModulePath` and loads the wrong
  `Microsoft.PowerShell.Utility`. The tests keep `PSModulePath` as it is.
- What `Invoke-RestMethod` returns for install.ps1, in two parts:
  - (a) The local test server. The first and second runs' `irm | iex`
    worked (see above), but the Content-Type Python's `http.server` sent for
    `.ps1` on the Windows runner was not recorded. release.yml now sets
    `application/octet-stream` for `.ps1`, and both PowerShell steps
    print the served Content-Type and the type `Invoke-RestMethod`
    returns, failing unless they are `application/octet-stream` and
    `System.String`. Seen on the Windows runner under 5.1.26100.33822
    and 7.6.10 in the third run (see "Release and CI workflows, third
    run"); other Windows PowerShell builds are not checked.
  - (b) GitHub. Which Content-Type GitHub sends for a release asset
    named `install.ps1`, and whether `irm <url> | iex` works with it
    under Windows PowerShell 5.1 and PowerShell 7, cannot be seen
    before a release exists.
- Whether install.sh and install.ps1 work against the default
  `https://github.com/afsharid/pqcheck/releases`: the `latest/download`
  redirect and the redirect to GitHub's asset host were tried only
  against local test servers, since no release exists.
- Whether a copy install.ps1 fetches from `https://github.com` carries a
  `Zone.Identifier` stream (only `http://127.0.0.1` downloads were
  checked), and how
  SmartScreen treats an unsigned pqcheck.exe.
- How Gatekeeper treats a pqcheck binary downloaded with a web browser
  (with `com.apple.quarantine`); README only says the system may warn or
  refuse.
- Which Windows builds other than the `windows-2025-vs2026` runner image
  ship an OpenSSH `ssh-keygen` with `-Y verify` at
  `C:\Windows\System32\OpenSSH\ssh-keygen.exe`.
- Whether `gh release download` fetches a draft release by its tag.
- The SHA-256 of GitHub's source tarball for a tag is known only once the
  repository is public; the Homebrew formula for a real release is filled
  then (docs/RELEASING.md).
- Runtime behavior of a GitHub Actions job referencing `environment:` in a
  private repository on a plan without private-repository environments (such as
  GitHub Free): `docs.github.com` (read 2026-12-04) states that GitHub Free
  users can only configure environments for public repositories and that
  converting a public repository to private causes configured protection rules
  and environment secrets to be ignored, but does not explicitly state whether
  a workflow job with `environment:` in a GitHub Free private repository runs
  (ignoring environment features) or fails with an error.
- Whether a tag deployment policy (`type: tag`) with a pattern such as `v*` is
  matched against the short tag name or the full `refs/tags/...` ref:
  `docs.github.com` (read 2026-12-04) states that rules are matched against
  `GITHUB_REF`, while its examples (`releases/*`) omit the `refs/heads/` or
  `refs/tags/` prefix; exact tag-pattern matching was not tested against live
  GitHub.
- The owning account's GitHub plan is unknown; on 2026-12-04,
  `gh api user --jq .plan` returned `null` with the token in use.
