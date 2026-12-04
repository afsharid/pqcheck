# Messaging (`messaging.imessage`, `messaging.signal`)

## What the finding means

Whether a chat uses a post-quantum protocol cannot be seen from outside
the app, so these findings are never `protected` or `capable`.

- iMessage (macOS only): Apple's PQ3 protocol rolled out with macOS 14.4,
  and iMessage conversations between devices that support it move to it
  automatically (Apple Security Research,
  [iMessage with PQ3](https://security.apple.com/blog/imessage-pq3/)).
  pqcheck reads the macOS version from `SystemVersion.plist`. Below 14.4
  the finding is `unprotected`; from 14.4 it is `unknown`.
- Signal Desktop: Signal's PQXDH is used "for chats initiated after both
  sides of the chat are using the latest Signal software" (Signal,
  [Quantum Resistance and the Signal Protocol](https://signal.org/blog/pqxdh/)).
  No source names the first Signal Desktop version, so the finding is
  always `unknown`, with the version and where it was read when pqcheck
  can read it.

pqcheck finds Signal Desktop in `/Applications` and `~/Applications` on
macOS, as the `signal-desktop` deb package, snap or Flatpak on Linux, and in
`%LOCALAPPDATA%\Programs\signal-desktop` on Windows. It does not start
either app. `~/Applications` and the user Flatpak are skipped, and named
as skipped, when the home directory is empty or relative. Sources: [FACTS](../FACTS.md), "Messaging".

## Check by hand

On macOS (iMessage PQ3 needs macOS 14.4 or later):

```sh
sw_vers -productVersion
```

On Debian and Ubuntu:

```sh
dpkg-query -W signal-desktop
```

## What to do

- Keep macOS and Signal Desktop up to date, and ask the people you talk
  with to do the same: the protocol is used only when both sides support
  it.

## Limits

- pqcheck cannot see whether iMessage is signed in, which protocol a chat
  uses, or the other side's devices.
- An AppImage or a Signal Desktop installed to another directory is not
  found.
