# Plan

## Threat model

- The main risk is "harvest now, decrypt later": traffic and files recorded
  today are decrypted once the capability exists.
- Priority one is key exchange and long-lived encrypted files. Signatures and
  authentication keys come second: forging them needs the capability at the
  time of the attack.
- Lattice schemes may weaken too (see `docs/FACTS.md`, November 2026 results).
  pqcheck therefore recommends hybrids and keeps algorithms replaceable.
- Symmetric encryption (AES-256, disk encryption) is out of the threat's
  practical reach. pqcheck reports whether disk encryption is on, nothing more.

## Audited items

| Item | Check | Fix |
|---|---|---|
| SSH | effective key exchange order, client version | user config line |
| TLS / browsers | hybrid group support, real handshake | upgrade advice |
| OpenSSL | ML-KEM and ML-DSA availability | install advice |
| File encryption | age and GnuPG version and key type | re-encryption guide |
| VPN | WireGuard preshared key or post-quantum tunnel | guide |
| Messaging | Signal and iMessage versions | upgrade advice |
| Disk | FileVault, BitLocker, LUKS state | report only |

## Phase 0 — Skeleton (done)

- [x] `pqcheck audit` reports the SSH key exchange preference with evidence.
- [x] `make check` exits 0 on macOS.

## Phase 1 — Core and SSH

- [ ] `audit --json` and text output share one renderer; exit codes follow `--help`.
- [ ] SSH audit reports client version and effective order on macOS, Linux, Windows.
- [ ] `verify ssh <host>` performs a real key exchange with `golang.org/x/crypto/ssh`,
      without authenticating, and reports the negotiated algorithm.
- [ ] `docs/FACTS.md`: the Windows OpenSSH claim moves to "Verified" or stays
      "Unverified" with the reason.

Done when: CI passes on all three systems, and `verify ssh github.com` prints
the negotiated algorithm on the owner's Mac.

## Phase 2 — TLS and browsers

- [ ] `verify tls <host>` reports the negotiated group using `crypto/tls`.
- [ ] Audit detects installed browsers and their versions per OS.
- [ ] A table maps browser versions to default hybrid support, each row sourced.

Done when: a hybrid handshake test against a known post-quantum server passes
in CI on all three systems, and a classical-only test server yields `unprotected`.

## Phase 3 — fix

- [ ] `fix` prints a unified diff of each planned change.
- [ ] `fix --apply` backs up, writes, then runs the matching audit again.
- [ ] `fix --undo` restores the latest backup.
- [ ] SSH fix handles: missing config file, existing `KexAlgorithms` line,
      `Host *` block present or absent, Windows path and line endings.

Done when: tests in a temporary home directory show `audit` unprotected →
`fix --apply` → `audit` protected → `fix --undo` → file identical byte for byte.

## Phase 4 — Files, VPN, messaging, disk

- [ ] age and GnuPG: detect version and whether keys are post-quantum.
- [ ] WireGuard: detect a preshared key without reading its value.
- [ ] Messaging and disk checks report with evidence or `unknown`.
- [ ] Each item without an automatic fix links to a guide under `docs/guides/`.

Done when: every row of "Audited items" returns a finding on all three systems.

## Phase 5 — Release

- [ ] Reproducible builds: two builds of one commit give identical checksums.
- [ ] Release artifacts for six targets (three systems, amd64 and arm64) with
      checksums and signatures.
- [ ] Install paths: Homebrew, winget, a Linux package or install script.
- [ ] README: install, usage, threat model, limits of the tool.

Done when: a clean machine of each system installs pqcheck from the documented
command and `pqcheck audit` runs. Publishing needs the owner's approval.

## Out of scope

Enterprise fleets, mobile devices, a graphical interface, telemetry.
