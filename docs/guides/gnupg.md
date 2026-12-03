# GnuPG encryption keys (`files.gnupg`)

## What the finding means

People who send you encrypted mail or files with OpenPGP encrypt to your
encryption subkey. RSA, ElGamal, ECDH (such as `cv25519`) and X25519
subkeys are classical: a message encrypted to them today could be
decrypted later by a quantum computer. GnuPG 2.5 adds composite subkeys
that combine ML-KEM (Kyber) with an elliptic curve, shown as
`ky768_cv25519` or `ky768_bp256`.

pqcheck runs the first `gpg` on PATH with `--version`, and for GnuPG 2.2,
2.4 and 2.5 lists the public keys of `$GNUPGHOME` (when absolute) or
`~/.gnupg` with options that write no file and start no agent. A
certificate (a primary key and its subkeys) is yours when
`private-keys-v1.d` holds a file named after a keygrip of any of its
keys; pqcheck checks that the file exists (following a symlink) and does
not open it. Every usable encryption key of your certificate is judged,
also one whose secret part is not on this computer: it is still in your
public key, and people can encrypt to it. Certificates with no such file
are other people's and are not judged. pqcheck skips revoked, expired
and disabled keys and never reads user IDs.

- `unprotected`: one of your usable encryption keys is RSA, ElGamal,
  ECDH or X25519.
- `protected`: you have at least one usable encryption key, and every one
  is an ML-KEM hybrid.
- `unknown`: no such key, another algorithm, a key file name that is a
  link with no target (and no classical key), keys that may be kept by
  keyboxd (`use-keyboxd` in `common.conf`, a `common.conf` pqcheck cannot
  read, or `public-keys.d/pubring.db`), another GnuPG version or build
  (the first line of `gpg --version` must be exactly
  `gpg (GnuPG) X.Y.Z`), a key file name that is not a regular file, an
  unknown home directory, Windows, or a listing pqcheck could not read.

pqcheck changes nothing.

Sources: [FACTS](../FACTS.md), "GnuPG".

## Check by hand

```sh
gpg --version | head -1
gpg --list-secret-keys --keyid-format long
```

In the output, look at each `ssb` line marked `[E]`: `rsa…`, `elg…`,
`cv25519`, `nistp…` or `brainpool…` alone are classical; a name
starting with `ky` (such as `ky768_cv25519`) is hybrid. Lines marked `[revoked]` or `[expired]` no longer
count.

## What to do

1. Install GnuPG 2.5 or later (`gpg --version` shows `Kyber` under
   `Pubkey`).
2. Add a hybrid encryption subkey to your key:

   ```sh
   gpg --quick-add-key <fingerprint> ky768_cv25519 encr 2y
   ```

3. Publish the updated public key the way you published it before, so
   people who write to you get the new subkey.
4. When your contacts have it, let the old encryption subkey expire or
   revoke it (`gpg --edit-key <fingerprint>`, then `key N`, `expire` or
   `revkey`, `save`). Keep its secret part: you need it to read old
   messages.

Older OpenPGP software that does not know Kyber cannot encrypt to the new
subkey; check what your contacts use first.

## Limits

- pqcheck does not see which subkey a sender's software picks, and
  messages already encrypted to a classical subkey stay readable by anyone
  who stored them, once quantum computers can break that subkey.
- An encryption subkey counts even when its secret part was deleted or
  is kept on another computer, as long as it is valid in your public key.
  Let it expire or revoke it to stop it counting.
- A link in `private-keys-v1.d` with no target makes its certificate
  yours, but pqcheck cannot tell which key it stood for, so the finding
  is then `unprotected` (a classical key) or `unknown`, never
  `protected`.
- A certificate whose secret parts are all elsewhere (an offline primary
  key and no subkey secrets on this computer) looks like someone else's
  and is not judged.
- Keys kept by keyboxd, on GnuPG for Windows (Gpg4win), or in another
  keyring are not judged.
- Signing keys are not judged; "harvest now, decrypt later" concerns
  encryption.
