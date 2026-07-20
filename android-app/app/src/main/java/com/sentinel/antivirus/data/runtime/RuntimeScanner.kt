package com.sentinel.antivirus.data.runtime

/**
 * Reads a running process's memory through a privileged [Shell].
 *
 * `/proc/<pid>/mem` exposes the whole address space, but only to a reader with
 * permission — which on Android means root. Each read seeks to an address and
 * pulls a byte range with `dd`; `skip_bytes`/`count_bytes` let the offset and
 * length be plain byte counts rather than block multiples. A failed read (a
 * region unmapped between listing and reading, a guard page) returns null, which
 * the scanner treats as "skip this region", never as "empty".
 */
class ProcMemReader(private val shell: Shell, private val pid: Int) : MemoryReader {
    override fun read(address: Long, size: Int): ByteArray? {
        if (size <= 0) return null
        val cmd = "dd if=/proc/$pid/mem bs=1048576 iflag=skip_bytes,count_bytes " +
            "skip=$address count=$size 2>/dev/null"
        val bytes = shell.execBytes(cmd) ?: return null
        return if (bytes.isEmpty()) null else bytes
    }
}

/**
 * Scans the live memory of running apps — the detection layer that only a rooted
 * device can run, and the one that sees what static analysis cannot.
 *
 * The reason this exists sits in one sentence: a packed or downloaded payload is
 * unreadable on disk and unavoidable in memory. An app can ship a harmless-
 * looking APK and pull its real code down after install; the file scan finds
 * nothing, and only looking at what the process actually loaded catches it.
 *
 * Everything here takes a [Shell], so the orchestration is testable with a
 * scripted shell; [RootShell] is the real one. Off a rooted device the whole
 * thing returns [MemoryEvidence.NONE] with `scanned = false`, which callers must
 * read as "not checked", not "clean".
 */
object RuntimeScanner {

    val available: Boolean get() = RootShell.rooted

    /** Scan one app by package name, resolving it to a pid first. */
    fun scanPackage(pkg: String, shell: Shell = RootShell): MemoryEvidence {
        if (!shell.rooted) return MemoryEvidence.NONE
        val pid = pidOf(pkg, shell) ?: return MemoryEvidence.NONE
        return scanPid(pid, shell)
    }

    /** Scan one running process by pid. */
    fun scanPid(pid: Int, shell: Shell = RootShell): MemoryEvidence {
        if (!shell.rooted) return MemoryEvidence.NONE
        val maps = shell.exec("cat /proc/$pid/maps") ?: return MemoryEvidence.NONE
        val regions = ProcMaps.parse(maps)
        if (regions.isEmpty()) return MemoryEvidence.NONE
        return MemoryScanner.scan(regions, ProcMemReader(shell, pid))
    }

    /**
     * Resolve a package name to a running pid.
     *
     * `pidof` is the clean path; not every image ships it, so a failed or empty
     * result falls back to matching the package against each process's
     * `/proc/<pid>/cmdline`. Returns the first match, or null if the app is not
     * currently running — memory analysis only applies to a live process.
     */
    fun pidOf(pkg: String, shell: Shell = RootShell): Int? {
        shell.exec("pidof $pkg")?.trim()?.split(Regex("\\s+"))?.firstOrNull()
            ?.toIntOrNull()?.let { return it }

        // Fallback: scan cmdlines. `grep -l` over /proc/*/cmdline, then take the
        // pid out of the path. cmdline is NUL-terminated, so an exact match needs
        // the package to be the whole first argument.
        val listing = shell.exec(
            "for p in /proc/[0-9]*; do " +
                "c=\$(cat \$p/cmdline 2>/dev/null | tr '\\0' ' '); " +
                "case \"\$c\" in \"$pkg\"*) echo \${p##*/} ;; esac; done"
        ) ?: return null
        return listing.trim().split(Regex("\\s+")).firstOrNull()?.toIntOrNull()
    }
}
