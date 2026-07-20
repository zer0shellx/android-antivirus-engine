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

## Live network monitoring

Alongside memory, the runtime layer reads an app's **live network connections**
— the behavioural half of the brief without the risk of a traffic-intercepting
VPN. It only *observes* the kernel's socket tables, so it can never break
connectivity.

`/proc/<pid>/net/tcp` lists the whole device's sockets (all apps share one
network namespace), so a connection is tied to its app by the **uid** column.
`RuntimeNetworkMonitor` reads the target's uid from `/proc/<pid>/status`, then
keeps only the rows that uid owns, and picks out established connections to
routable public addresses — the app talking to the internet right now.

Verify on the emulator:

```sh
adb shell su -c "cat /proc/<pid>/status | grep Uid"      # the app's uid
adb shell su -c "cat /proc/<pid>/net/tcp"                # the socket table
# rows in state 01 (ESTABLISHED) owned by that uid, with a routable
# rem_address, are the app's live internet connections.
```

The address column is the classic trap: `0100007F` is `127.0.0.1`, stored
little-endian. The parser is pinned to that in tests.

## Spawned-process monitoring

The third runtime monitor watches an app's **child processes**. A sandboxed app
does its work in-process through the framework; when it instead executes a
separate program — `su` for root, a shell to run a command string, `pm` to
install another package, `mount` to remount the system — that is abuse the
sandbox is meant to stop, and it shows up only at runtime, as a child process.

`RuntimeProcessMonitor` reads every process's pid, parent pid and command line
from `/proc`, walks the tree down from the target app, and flags any descendant
running one of those external binaries. The walk is transitive, because `su`
usually spawns a shell which spawns the real command.

Verify on the emulator:

```sh
# Watch an app's descendants and what they run:
adb shell su -c "for p in /proc/[0-9]*; do \
  echo \"\${p##*/}|\$(sed -n 's/^PPid:[[:space:]]*//p' \$p/status)|\$(cat \$p/cmdline | tr '\\0' ' ')\"; \
  done" | grep -A2 <app-pid>
```

An easy end-to-end test: a small app that calls `Runtime.exec("su")` (or `sh`)
shows up as a child process named `su`/`sh` under the app's pid, and
`RuntimeProcessMonitor.monitorPackage(pkg)` reports `requestedRoot` /
`spawnedShell`.

## File-access monitoring

The fourth runtime monitor watches the files an app has **open**. Android gives
every app a private directory under `/data/data/<package>/` that no other app may
read; an open descriptor pointing into a package that is not the app's own means
it crossed that line — reading another app's databases, tokens or messages. That
is the core of spyware, and there is no permission for it, so it appears only
here, as a live open file.

`FileAccessMonitor` reads the process's package from its cmdline, lists
`/proc/<pid>/fd`, resolves each descriptor, and flags any file under another
package's data directory (or a protected system store). The app's own files,
framework files, libraries, device nodes and sockets are all ordinary and stay
quiet.

Verify on the emulator:

```sh
adb shell su -c "ls -l /proc/<pid>/fd"     # each fd -> the file it points to
# a target under /data/data/<other-package>/ is the app reading data not its own.
```

### If `su` is unavailable

Some images have root adbd but no `su` binary for apps to call. Options, in order
of ease:

1. Use an **AOSP / "Google APIs" userdebug** image — it ships `su`.
2. Flash **Magisk** onto the emulator.
3. For a quick primitive check without the app, run the `dd`/`maps` commands
   above directly over `adb shell su` — that proves the reads the module depends
   on, even before wiring them through the app.
