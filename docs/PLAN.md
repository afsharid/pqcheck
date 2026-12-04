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

- [x] `audit --json` and text output share one renderer; exit codes follow `--help`.
- [x] SSH audit reports client version and effective order on macOS, Linux, Windows.
- [x] `verify ssh <host>` performs a real key exchange with `golang.org/x/crypto/ssh`,
      without authenticating, and reports the negotiated algorithm.
- [x] `docs/FACTS.md`: the Windows OpenSSH claim moves to "Verified" or stays
      "Unverified" with the reason.

Done when: CI passes on all three systems, and `verify ssh github.com` prints
the negotiated algorithm on the owner's Mac.

## Phase 2 — TLS and browsers

- [x] `verify tls <host>` reports the negotiated group using `crypto/tls`.
- [x] Audit detects installed browsers and their versions per OS.
- [x] A table maps browser versions to default hybrid support, each row sourced.

Done when: a hybrid handshake test against a known post-quantum server passes
in CI on all three systems, and a classical-only test server yields `unprotected`.

## Phase 3 — fix

- [x] `fix` prints a unified diff of each planned change.
- [x] `fix --apply` backs up, writes, then runs the matching audit again.
- [x] `fix --undo` restores the latest backup.
- [x] SSH fix handles: missing config file, existing `KexAlgorithms` line,
      `Host *` block present or absent, Windows path and line endings.

Done when: tests in a temporary home directory show `audit` unprotected →
`fix --apply` → `audit` protected → `fix --undo` → file identical byte for byte.
(Since the `capable` status, branch fix-pre-release, the audit after
`fix --apply` is `capable`: a client preference is not a negotiated
exchange. `scripts/fix-e2e.sh` and the CI fix steps check `capable`.)

## Phase 4 — Files, VPN, messaging, disk

- [x] age and GnuPG: detect version and whether keys are post-quantum.
- [x] WireGuard: detect a preshared key without reading its value.
- [x] Messaging and disk checks report with evidence or `unknown`.
- [x] Each item without an automatic fix links to a guide under `docs/guides/`.

Done when: every row of "Audited items" returns a finding on all three systems.

## Phase 5 — Release

- [x] Reproducible builds: two builds of one commit give identical checksums.
- [x] Release artifacts for six targets (three systems, amd64 and arm64) with
      checksums and signatures.
- [x] Install paths: Homebrew, winget, a Linux package or install script.
- [x] README: install, usage, threat model, limits of the tool.

Done when: a clean machine of each system installs pqcheck from the documented
command and `pqcheck audit` runs. Publishing needs the owner's approval.

## Out of scope

Enterprise fleets, mobile devices, a graphical interface, telemetry.
