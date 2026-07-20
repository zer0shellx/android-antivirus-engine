# Runtime memory scanning (root)

Static analysis reads the APK on disk. A packed or downloaded payload is
scrambled there and only becomes real code once the process unpacks it into
memory. This module reads a running app's memory and looks for that code — the
thing a file scan structurally cannot see.

It needs **root**, which on a normal consumer phone is not available. That is by
design in the brief ("signed system-level application"): the feature targets a
privileged deployment, and the natural place to run and verify it is a **rooted
Android Studio emulator**.

## What it detects

- **Unpacked DEX** — a DEX image (`dex\n0…`) sitting in an *anonymous* memory
  region (no file behind it). This is code loaded after install: a dropper's
  payload, a packer's decrypted classes, an `InMemoryDexClassLoader` blob.
- **Injected native code** — an ELF image in anonymous memory.
- **Writable-and-executable pages** — the footprint of code written then run
  (weak on its own; the ART JIT does this legitimately, so it is reported, not
  convicted on).
- **Indicators from the unpacked code** — the string table of a DEX recovered
  from memory is lifted and run through the IOC extractor, so a C2 URL the packed
  APK hid is read back in the clear.

## Architecture

The detection core (`MemoryScanner`, `ProcMaps`) is pure and unit-tested on
fabricated memory — 23 tests, no device. The only part that needs a device is
the `su` channel (`RootShell`) and reading `/proc/<pid>/mem` (`ProcMemReader`),
both behind the `Shell` interface so everything above them is testable.

```
RuntimeScanner.scanPackage(pkg)
  -> RootShell (su)          # rooted device only
  -> pidof / cmdline         # package -> pid
  -> cat /proc/<pid>/maps    # ProcMaps.parse -> regions
  -> ProcMemReader (dd)      # read anonymous regions
  -> MemoryScanner.scan      # detect unpacked DEX / ELF / w+x / IOCs
  -> MemoryEvidence
```

Off a rooted device, `RootShell.rooted` is false and `RuntimeScanner` returns
`MemoryEvidence.NONE` with `scanned = false` — "not checked", never "clean".

## Verifying on a rooted emulator

Use an emulator image **without Google Play** (those support `adb root`); the
"Google APIs" or AOSP system images do, "Google Play" images do not.

```sh
# 1. Start the emulator, then get root and confirm it.
adb root                      # should print "restarting adbd as root"
adb shell id                  # uid=0(root) ...

# 2. Confirm the app can escalate. If `su` is missing on the image, install
#    Magisk, or use a "userdebug"/AOSP eng image which ships su.
adb shell su -c id            # uid=0

# 3. Install the app and pick a target process to inspect.
adb install app/build/outputs/apk/debug/app-debug.apk
adb shell pidof com.sentinel.antivirus     # or any running package

# 4. Sanity-check the raw primitives the module uses:
adb shell su -c "cat /proc/<pid>/maps | head"
adb shell su -c "dd if=/proc/<pid>/mem bs=1048576 iflag=skip_bytes,count_bytes skip=<addr> count=16 2>/dev/null | xxd"
```

To exercise the detection end to end, run any app that uses
`InMemoryDexClassLoader` (or a small test app that loads a DEX from a byte
array); its unpacked classes appear in an anonymous region and
`RuntimeScanner.scanPackage(pkg)` reports `unpackedDex >= 1`.

### If `su` is unavailable

Some images have root adbd but no `su` binary for apps to call. Options, in order
of ease:

1. Use an **AOSP / "Google APIs" userdebug** image — it ships `su`.
2. Flash **Magisk** onto the emulator.
3. For a quick primitive check without the app, run the `dd`/`maps` commands
   above directly over `adb shell su` — that proves the reads the module depends
   on, even before wiring them through the app.
