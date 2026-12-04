# Browsers (`browser.*`)

## What the finding means

pqcheck reads each browser's version from its files or package database
and compares it with a sourced threshold: the first version that offers
the hybrid key exchange X25519MLKEM768 by default. Chrome and Edge 131,
Firefox 132 (over HTTP/3 from 135), and Safari on macOS 26, because Safari
uses the system TLS stack (see [FACTS](../FACTS.md), "Browser defaults").

- `unprotected`: the version is below the threshold.
- `unknown`: the version is at or above it, or pqcheck has no sourced
  threshold (Brave, Chromium, Opera, Vivaldi), or the version could not be
  read. A version number is not an observation: an enterprise policy, a
  preference or a flag may turn the default off, and pqcheck reads none of
  them.

pqcheck never starts a browser and never reports one as
`protected` or `capable`.

## Check by hand

Open https://pq.cloudflareresearch.com/ in the browser. The page shows the
key exchange that browser negotiated with it.

## What to do

- Update the browser, or macOS for Safari.
- If the page above shows a classical key exchange in an up-to-date
  browser, look for a policy or flag that turns post-quantum key agreement
  off.

## Limits

- The result covers the browser's default, not every site: the server
  must support the hybrid too. `pqcheck verify tls <host>` shows what a
  given server negotiates.
