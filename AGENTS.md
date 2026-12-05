# pqcheck

A single-binary CLI for macOS, Windows and Linux. It tells an individual user
whether their machine is protected against "harvest now, decrypt later", applies
the safe fix, and proves the result with a real handshake.

## Check

Run before calling any change done:

```bash
make check
```

On Windows, where `make` is absent: `go vet ./... && go test ./... && go build ./cmd/pqcheck`.

## Evidence rule

Every check returns a `finding.Finding` with one of four statuses.

- `protected`: the check observed post-quantum protection in use within its
  stated scope. `Evidence` holds the observed value: a negotiated group, a key
  header, an observed state that leaves no classical-only path. `verify tls`
  verifies the server certificate against the system roots; `verify ssh`
  verifies the key exchange negotiated with the target address under the
  client's `KexAlgorithms` order and makes no claim about `known_hosts` or host
  key authenticity (every `verify ssh` finding states this in its
  `HostIdentity` field: the `identity` line in text output and `host_identity`
  in JSON).
- `capable`: the check observed that the software can use, or is set to offer,
  post-quantum protection, and observed no use of it. `Evidence` holds the
  observed value: an effective config line, a listed algorithm.
- `unprotected`: the check observed classical-only protection. `Evidence` holds
  the observed value.
- `unknown`: the check could not observe either. This is a valid result. Return
  it whenever the tool is missing, the command fails or the output is unparsed.

An `unknown` finding sets `Absent` only on a positive observation that the
item is not installed; an absent item does not count toward the exit code.
A version number alone supports `unknown` or `unprotected`, never `protected`
or `capable`. A setting or a capability supports `capable`, never `protected`.
A wrong `protected` harms the user more than a missing check does.

## Command contracts

- `audit` reads. It writes no file and opens no network connection.
- `fix` prints the change by default. `fix --apply` copies the target file to a
  timestamped backup first, then writes. `fix --undo` restores the backup byte
  for byte. `fix` writes user-level configuration only (for example
  `~/.ssh/config`); system paths such as `/etc/ssh` stay untouched.
- `verify` is the only command that uses the network. It prints each host it
  contacts before it connects.

## Cryptography

- Use the Go standard library and `golang.org/x/crypto` for every primitive and
  handshake. pqcheck contains no cryptographic implementation of its own.
- Recommend hybrid constructions (classical + post-quantum) everywhere. Keep
  algorithm names in data tables, one table per protocol, so one edit replaces
  an algorithm.
- Each algorithm table and each rule cites its source in `docs/FACTS.md`.

## Work process

1. Read `docs/PLAN.md` and take the first phase whose checklist is open.
2. Read `docs/FACTS.md` before writing any claim about an algorithm, a tool
   version or an operating system default. Move a claim from "Unverified" to
   "Verified" only with a command output or a primary source link.
3. Work on a branch named `phase-N-<slug>`, one branch and one pull request per phase. Commit small, staged by explicit path.
4. Before every push run `make check` and `gitleaks git`; both must exit 0. No secret, `.env` file or credential enters a commit.
5. Push the branch to `origin` (the private GitHub repository `pqcheck`) and open a pull request against `main`. Fix red CI jobs.
6. A phase is done when every "Done when" line in `docs/PLAN.md` holds, `make check` exits 0 and CI is green on macOS, Linux and Windows. Tick the boxes in the same pull request.
7. Merge with `git merge --no-ff --no-edit <branch>` and push `main`. Then take the next phase, through Phase 5, without asking.
8. Windows is tested by CI only. If a Windows failure survives three fix attempts, leave the box open, write the reason in the report and move to the next task.
9. If CI minutes run out, remove the macOS job from the CI matrix (macOS is tested locally) and say so in the report.
10. Owner approval is required for exactly three actions: making the repository public, publishing a GitHub release, and submitting to Homebrew, winget or any other package repository. In Phase 5 prepare everything, do not run these three steps, write their commands in the report and wait.

## Writing

Repository content is English. Reports to the owner are Turkish. Each report
starts with the commands run and their exit codes, then gives the pull request
and CI links, the assumptions made and what the checks leave unproven. After
Phase 5 give the final report and stop.
