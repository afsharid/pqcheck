# Releasing pqcheck

This is the owner's checklist. The examples use version `v0.1.0`; replace
`v0.1.0` and `0.1.0` with the version being released.

Three steps need the owner's approval and are marked **Owner approval
required**: making the repository public, publishing the release, and
sending pqcheck to Homebrew or winget. Nothing else here makes anything
public. A tag push makes a draft release, which only people with write
access to the repository can see.

The order is: run the checks, make the signing key once, then make the
repository public, then create the environment `release`, then tag the
release candidate `v0.1.0-rc3`, then tag `v0.1.0`, verify the draft and
publish it, then send pqcheck to Homebrew and winget.

## Checks before a release

Run these in a clean checkout of `main`. Each must exit 0.

```sh
make check
make release-repro
make release-repro-negative
make install-e2e
gitleaks git --no-banner .
```

- `make release-repro` builds the six binaries, copies the two install
  scripts and writes `SHA256SUMS` twice, from two different directories
  with separate caches, and compares them byte for byte.
- `make release-repro-negative` builds two different versions and passes
  only when the comparison reports a difference, which shows the comparison
  can fail.
- `make install-e2e` needs Docker. It installs pqcheck with `install.sh` in
  two Linux containers that have no network and runs `pqcheck audit`.

## One-time: the signing key

The release workflow signs `SHA256SUMS` with an Ed25519 SSH key in the
namespace `pqcheck-release`. Make the key once, on the owner's machine and
outside the repository. It has no passphrase because the workflow uses it
unattended; keep a backup copy offline.

```sh
mkdir -m 700 "$HOME/pqcheck-release"
ssh-keygen -t ed25519 -N '' -C pqcheck-release -f "$HOME/pqcheck-release/key"
```

The workflow reads the private key as the secret `RELEASE_SIGNING_KEY` of
the environment `release`; "The environment release" below stores it there.

Write the public key to `release/allowed_signers` and commit that file
through a pull request like any other change:

```sh
mkdir -p release
printf 'pqcheck-release namespaces="pqcheck-release" %s\n' "$(cut -d' ' -f1,2 "$HOME/pqcheck-release/key.pub")" > release/allowed_signers
git add release/allowed_signers
git commit -m 'release: add the release signing key'
```

Without the secret or without `release/allowed_signers`, a tag run stops
with an error before it makes a draft.

## Make the repository public

**Owner approval required.** The install commands, the source tarball and
the raw `release/allowed_signers` URL work for other people only once the
repository is public. On GitHub Free, environments and environment
secrets work in public repositories only (docs/FACTS.md, "GitHub Actions
environments and plans"), so this step comes before "The environment
`release`" — a private repository needs GitHub Pro for it.

```sh
gh repo edit afsharid/pqcheck --visibility public --accept-visibility-change-consequences
```

## The environment `release`

**Owner approval required. Not run by the workflow or by any script.**

Only the job `sign` of the release workflow names the environment
`release`, and only its signing step reads `RELEASE_SIGNING_KEY`. These
commands create the environment, allow it for `v*` tags only, store the key
as its secret and remove a repository-level secret of the same name, which
every job of every workflow could otherwise read.

On GitHub Free, environments and environment secrets work in public
repositories only; a private repository needs GitHub Pro (docs/FACTS.md,
"GitHub Actions environments and plans"). Run them after "Make the
repository public", or on GitHub Pro.

```sh
printf '%s\n' '{"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}' |
  gh api --method PUT repos/afsharid/pqcheck/environments/release --input -
gh api --method POST repos/afsharid/pqcheck/environments/release/deployment-branch-policies -f name='v*' -f type=tag
gh secret set RELEASE_SIGNING_KEY --env release --repo afsharid/pqcheck < "$HOME/pqcheck-release/key"
gh secret delete RELEASE_SIGNING_KEY --repo afsharid/pqcheck
```

Not verified (docs/FACTS.md, "Unverified"):

- whether the tag rule `v*` matches the tag `v0.1.0`: GitHub matches the
  rule against `GITHUB_REF`, which for a tag is `refs/tags/v0.1.0`, and
  `*` does not match `/`. Push a candidate tag first ("Release candidate:
  `v0.1.0-rc3`"); if the sign job is refused by the environment's rule,
  the pattern has to change;
- how the sign job behaves in a private repository on GitHub Free, where
  environments cannot be configured: it may run without the environment's
  secret and stop at "the RELEASE_SIGNING_KEY secret is not set", or fail
  before its first step. Either way no draft is made.

## Release candidate: `v0.1.0-rc3`

While the repository was private, `v0.1.0-rc1` and `v0.1.0-rc2` ran the
whole flow without making a release that could be taken for the real one.
Push `v0.1.0-rc3` now, after the environment `release` exists and before
`v0.1.0`: it proves that the `sign` job passes the environment's `v*` tag
rule and signs with the environment's secret. Its draft is marked as a
prerelease and is never published.

```sh
git switch main
git pull --ff-only
git tag -a v0.1.0-rc3 -m 'pqcheck v0.1.0-rc3'
git push origin v0.1.0-rc3
gh run list --repo afsharid/pqcheck --workflow release.yml --limit 3
gh release view v0.1.0-rc3 --repo afsharid/pqcheck --json isDraft,isPrerelease
```

Both `isDraft` and `isPrerelease` must be `true`. Then rebuild, compare
and verify the candidate as "Check the draft by rebuilding it" shows,
with `v0.1.0-rc3` in place of `v0.1.0` and `/tmp/pqcheck-v0.1.0-rc3` in
place of `/tmp/pqcheck-v0.1.0`. Leave the candidate's draft unpublished;
the release itself gets its own tag without a hyphen.

## Tag and draft

```sh
git switch main
git pull --ff-only
git tag -a v0.1.0 -m 'pqcheck v0.1.0'
git push origin v0.1.0
```

The tag must look like `v1.2.3` or `v1.2.3-rc1`. The release workflow then:

1. builds the six binaries and writes `SHA256SUMS` for them and for
   `install.sh` and `install.ps1`, checks that a second build is identical
   and that a different version is not;
2. in the job `sign`, which runs in the environment `release` and builds
   nothing, checks that the tagged commit is on `main`, checks the build's
   digests, signs `SHA256SUMS` and checks the signature;
3. on macOS, Linux and Windows, installs the build with `install.sh` or
   `install.ps1`, with Homebrew from a local tap on macOS and with winget
   from local manifests on Windows, and runs `pqcheck version` and
   `pqcheck audit`; on Windows it also rebuilds and compares `SHA256SUMS`;
4. makes a draft release with the binaries, `SHA256SUMS`,
   `SHA256SUMS.sig`, `install.sh` and `install.ps1`. A tag with a hyphen,
   such as `v0.1.0-rc.1`, makes the draft a prerelease
   (`scripts/release-flags.sh` adds `--prerelease`).

Follow the run:

```sh
gh run list --repo afsharid/pqcheck --workflow release.yml --limit 3
gh release view v0.1.0 --repo afsharid/pqcheck
```

## Check the draft by rebuilding it

Download the draft's files and rebuild the tag from a clean export. The two
`SHA256SUMS` files must be identical; they cover the six binaries and both
install scripts, eight lines.

```sh
mkdir -p /tmp/pqcheck-v0.1.0/draft /tmp/pqcheck-v0.1.0/src
gh release download v0.1.0 --repo afsharid/pqcheck --dir /tmp/pqcheck-v0.1.0/draft
git archive v0.1.0 | tar -x -C /tmp/pqcheck-v0.1.0/src
cd /tmp/pqcheck-v0.1.0/src
sh scripts/release-build.sh v0.1.0 /tmp/pqcheck-v0.1.0/rebuild
cmp /tmp/pqcheck-v0.1.0/rebuild/SHA256SUMS /tmp/pqcheck-v0.1.0/draft/SHA256SUMS
sh scripts/release-sign.sh verify release/allowed_signers /tmp/pqcheck-v0.1.0/draft
cd /tmp/pqcheck-v0.1.0/draft
shasum -a 256 -c SHA256SUMS
```

`release-build.sh` takes the Go release from the `toolchain` line in
`go.mod` and downloads it when needed, so the rebuild uses the same Go as
the workflow.

## Publish the release

**Owner approval required.**

```sh
gh release edit v0.1.0 --repo afsharid/pqcheck --draft=false
```

Afterwards, run the install command from README, "Install", on a machine
of each system, then `pqcheck audit`.

README, "Install", gives download commands for the latest published
release; they fail until the repository is public and a release is
published, so take the two steps above one after the other.

## Homebrew and winget

**Owner approval required.** Both use files that
`scripts/release-packaging.sh` fills from the published release. The
Homebrew formula builds from the source tarball GitHub makes for the tag,
and that tarball's SHA-256 is known only once the repository is public.

```sh
cd /tmp/pqcheck-v0.1.0
curl --proto '=https' -sSfL -o pqcheck-0.1.0.tar.gz https://github.com/afsharid/pqcheck/archive/refs/tags/v0.1.0.tar.gz
sum=$(shasum -a 256 pqcheck-0.1.0.tar.gz | cut -c1-64)
sh src/scripts/release-packaging.sh v0.1.0 draft/SHA256SUMS https://github.com/afsharid/pqcheck/releases/download/v0.1.0 https://github.com/afsharid/pqcheck/archive/refs/tags/v0.1.0.tar.gz "$sum" packaging
```

This writes `packaging/homebrew/pqcheck.rb` and three winget manifest files
in `packaging/winget/`.

### Homebrew: the tap afsharid/homebrew-pqcheck

pqcheck goes into its own tap. Users then run
`brew install afsharid/pqcheck/pqcheck`.

```sh
gh repo create afsharid/homebrew-pqcheck --public --description 'Homebrew tap for pqcheck'
gh repo clone afsharid/homebrew-pqcheck /tmp/pqcheck-v0.1.0/tap
mkdir -p /tmp/pqcheck-v0.1.0/tap/Formula
cp /tmp/pqcheck-v0.1.0/packaging/homebrew/pqcheck.rb /tmp/pqcheck-v0.1.0/tap/Formula/pqcheck.rb
cd /tmp/pqcheck-v0.1.0/tap
git add Formula/pqcheck.rb
git commit -m 'pqcheck 0.1.0'
git push origin HEAD
brew install --build-from-source afsharid/pqcheck/pqcheck
brew test afsharid/pqcheck/pqcheck
```

For a later version, replace `Formula/pqcheck.rb` with the newly filled
file and commit it the same way.

### winget: a pull request to microsoft/winget-pkgs

The manifests go to `manifests/a/afsharid/pqcheck/0.1.0/` in a fork of
`microsoft/winget-pkgs`. Validate and try them on a Windows machine first,
in a directory that holds a copy of `packaging`:

```powershell
winget validate --manifest packaging\winget
winget settings --enable LocalManifestFiles
winget install --manifest packaging\winget
```

Then open the pull request:

```sh
gh repo fork microsoft/winget-pkgs --clone=false
git clone --filter=blob:none --sparse https://github.com/afsharid/winget-pkgs /tmp/pqcheck-v0.1.0/winget-pkgs
cd /tmp/pqcheck-v0.1.0/winget-pkgs
git sparse-checkout add manifests/a/afsharid
git switch -c afsharid.pqcheck-0.1.0
mkdir -p manifests/a/afsharid/pqcheck/0.1.0
cp /tmp/pqcheck-v0.1.0/packaging/winget/*.yaml manifests/a/afsharid/pqcheck/0.1.0/
git add manifests/a/afsharid/pqcheck/0.1.0
git commit -m 'New package: afsharid.pqcheck version 0.1.0'
git push origin afsharid.pqcheck-0.1.0
gh pr create --repo microsoft/winget-pkgs --head afsharid:afsharid.pqcheck-0.1.0 --web
```

`--web` opens the pull request form in the browser so that the repository's
own checklist can be filled in.

## Update README after Homebrew and winget

Each change below is a normal pull request against `main`, made only after
the thing it describes exists.

Once the tap `afsharid/homebrew-pqcheck` exists and `brew test` passes,
add this command to README, "Install", for macOS and Linux:

```sh
brew install afsharid/pqcheck/pqcheck
```

Once microsoft/winget-pkgs has merged the pull request for
`afsharid.pqcheck`, add this command to README, "Install", for Windows:

```powershell
winget install afsharid.pqcheck
```
