# Performance Benchmarking Guide (D7)

The PDF sets performance targets of **sub-2% battery drain** and **sub-100MB
memory** during idle real-time protection. This guide gives repeatable `adb`
procedures to measure CPU, memory, battery, and scan throughput on a connected
device or emulator. Record results in the table at the end.

Prerequisites: the debug APK installed, `adb` on PATH, USB debugging enabled.

```bash
PKG=com.sentinel.antivirus
adb install -r android-app/app/build/outputs/apk/debug/app-debug.apk
```

## 1. Memory footprint (target: < 100 MB)

Measure total PSS while the app sits idle with protection on:

```bash
adb shell dumpsys meminfo $PKG | grep -E "TOTAL PSS|TOTAL RSS"
```

Take three readings 30s apart after launch and average the `TOTAL PSS` (KB).
Divide by 1024 for MB.

## 2. Idle CPU (real-time protection running)

```bash
# Snapshot CPU over a 60s idle window
adb shell top -b -n 1 | grep $PKG
# Or cumulative CPU time before/after a 5-min idle period:
adb shell cat /proc/$(adb shell pidof $PKG)/stat | awk '{print $14+$15}'   # utime+stime jiffies
```

Convert jiffies to % over the window: `(delta_jiffies / clk_tck) / seconds * 100`
(`clk_tck` is typically 100).

## 3. Battery drain (target: < 2%)

```bash
adb shell dumpsys batterystats --reset
# leave protection on and the device idle (screen off) for a fixed period, e.g. 1h
adb shell dumpsys batterystats $PKG | grep -A5 "Estimated power use"
```

Report the app's share of estimated power use over the window as a percentage.

## 4. Scan throughput (on-demand full-device scan)

The scan hashes every installed APK. Time it and derive MB/s:

```bash
# Count + total size of installed APKs for context
adb shell pm list packages -f | wc -l
```

In-app: run a full scan and read the completion line ("N apps hashed").
Wrap the scan in a stopwatch, or add temporary `SystemClock.elapsedRealtime()`
logging around `DeviceScanner.run` and read it with:

```bash
adb logcat | grep -i sentinel
```

Throughput = (sum of APK sizes in MB) / (scan seconds).

## 5. APK / file scan latency

Time a single file scan (hash + match) for a known-size file. The dominant cost
is I/O + hashing; expect roughly hundreds of MB/s on modern hardware.

## Results template

| Metric | Target | Measured | Device / Android | Notes |
|--------|--------|----------|------------------|-------|
| Idle memory (PSS) | < 100 MB | | | protection on, idle |
| Idle CPU | low | | | 5-min idle window |
| Battery drain | < 2% | | | 1h idle, screen off |
| Full-device scan | — | | | N apps, total MB |
| Single file scan | — | | | file size / time |

## Notes on methodology

- Measure on a physical device for battery; emulator battery stats are synthetic.
- Disable auto-sync and background apps to isolate Sentinel's footprint.
- Run each measurement three times and report the median.
- The hashing engine reads in 64 KB blocks and computes MD5 + SHA-256 in one
  pass, so scan time scales linearly with total bytes hashed.
