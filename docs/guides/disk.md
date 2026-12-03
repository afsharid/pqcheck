# Disk encryption (`disk.filevault`, `disk.bitlocker`, `disk.luks`)

## What the finding means

pqcheck reports whether the system volume is encrypted. It reports only
that volume; it does not inspect the cipher, how the key is stored,
recovery key escrow or any other volume. It changes nothing.

- macOS, `disk.filevault`: the output of `/usr/bin/fdesetup status`.
  `FileVault is On.` gives `protected`, `FileVault is Off.` gives
  `unprotected`. On a Mac with Apple silicon or a T2 chip the data is
  encrypted even with FileVault off, but not tied to your login password
  (Apple, [Protect data on your Mac with FileVault](https://support.apple.com/guide/mac-help/mh11785/mac)).
- Windows, `disk.bitlocker`: the output of `manage-bde -status` for the
  system drive. `Protection On` with `Fully Encrypted` gives `protected`,
  `Protection Off` with `Fully Decrypted` gives `unprotected`. The command
  needs an administrator; without one, and for output in a language other
  than English, the result is `unknown`.
- Linux, `disk.luks`: no program runs. pqcheck reads which block device is
  mounted on `/` from `/proc/self/mountinfo` and follows it through
  `/sys/class/block`. A LUKS1 or LUKS2 dm-crypt layer under every part of
  it gives `protected` (at least one device and one LUKS layer must be
  seen); none gives `unprotected`. Plain dm-crypt, a root on
  overlay, tmpfs or ZFS, and anything pqcheck cannot read give `unknown`.

Sources: [FACTS](../FACTS.md), "Disk encryption".

## Check by hand

macOS:

```sh
fdesetup status
```

Windows, in a terminal opened as administrator:

```bat
manage-bde -status C:
```

Linux:

```sh
awk '$5 == "/"' /proc/self/mountinfo
cat /sys/class/block/dm-*/dm/uuid
```

A LUKS mapping's UUID starts with `CRYPT-LUKS1-` or `CRYPT-LUKS2-`.

## What to do

- macOS: Apple menu > System Settings > Privacy & Security > FileVault,
  then Turn on FileVault. You need to be an administrator. Keep the
  recovery key somewhere other than the Mac.
- Windows: Device Encryption or BitLocker; see Microsoft,
  [Device Encryption in Windows](https://support.microsoft.com/windows/device-encryption-in-windows-cf7e2b6f-3e70-4882-9532-18633605b7df).
- Linux: encrypting an existing system volume usually means reinstalling
  with disk encryption selected in the installer. Back up first.

## Limits

- Disk encryption protects a device that is lost or stolen. It does not
  protect data while it travels over a network.
- Only the system volume is reported. External drives, other partitions
  and swap are not checked.
- `unknown` is common: an encryption still in progress, suspended BitLocker
  protection and container root file systems all give it.
- On a btrfs root, pqcheck counts every member listed in
  `/sys/fs/btrfs/<uuid>/devices`, a seed device included. The target of
  a `btrfs replace` that is still running was not observed; check the
  volume by hand while one runs.
