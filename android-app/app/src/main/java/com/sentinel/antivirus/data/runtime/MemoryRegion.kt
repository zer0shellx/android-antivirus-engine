package com.sentinel.antivirus.data.runtime

/**
 * One mapped region of a process's address space, from `/proc/<pid>/maps`.
 *
 * Memory analysis exists to see what static analysis cannot. A packed or
 * dynamically-loaded payload is scrambled on disk, so scanning the APK finds
 * nothing — but to run, it must unpack itself into memory, and there the real
 * code sits in plain view. These regions are the map of where to look.
 *
 * The distinction that matters most is [fileBacked] versus anonymous. Code in a
 * region backed by a real `.so` or `.dex` on disk is code we could have scanned
 * statically. Executable code in an *anonymous* region — no file behind it — was
 * put there at runtime, which is exactly what a dropper, a packer's unpacking
 * stub, or an injected payload produces.
 */
data class MemoryRegion(
    val start: Long,
    val end: Long,
    val read: Boolean,
    val write: Boolean,
    val execute: Boolean,
    /** Backing file or pseudo-path (`[stack]`, `[anon:...]`), empty if truly anonymous. */
    val path: String
) {
    val size: Long get() = (end - start).coerceAtLeast(0)

    /** No real file on disk behind this memory. */
    val anonymous: Boolean get() =
        path.isEmpty() || path.startsWith("[anon") || path == "[heap]" || path == "[stack]"

    val fileBacked: Boolean get() = !anonymous

    /**
     * Writable *and* executable at once.
     *
     * Ordinary code is executable but read-only; ordinary data is writable but
     * not executable. A page that is both is the shape of self-modifying or
     * freshly-written-then-run code. Android's own ART JIT uses such pages
     * legitimately, so this is a signal to weigh, never a verdict — but on an
     * anonymous region it is the classic footprint of runtime code injection.
     */
    val writableExecutable: Boolean get() = write && execute

    /** Worth reading: has content, is readable, and is not a giant guard mapping. */
    fun isReadable(maxBytes: Long): Boolean = read && size in 1..maxBytes
}

/**
 * Parses the text of `/proc/<pid>/maps` into [MemoryRegion]s.
 *
 * Kept separate from the reading of memory itself so it can be tested against
 * real `maps` text without a device: the format is fixed and documented, and a
 * hostile or truncated line must be skipped, never crash the scan.
 *
 * A line looks like:
 * ```
 * 12c00000-12e00000 rw-p 00000000 00:00 0          [anon:dalvik-main space]
 * 7f8a2c00000-7f8a2c05000 r-xp 00000000 fd:00 1234  /system/lib64/libc.so
 * ```
 * columns: address-range, perms, offset, device, inode, optional pathname.
 */
object ProcMaps {

    /** A maps file with more lines than this is treated as hostile and truncated. */
    private const val MAX_LINES = 100_000

    fun parse(text: String): List<MemoryRegion> {
        val out = ArrayList<MemoryRegion>()
        var lineCount = 0
        for (raw in text.lineSequence()) {
            if (lineCount++ >= MAX_LINES) break
            parseLine(raw)?.let(out::add)
        }
        return out
    }

    fun parseLine(line: String): MemoryRegion? {
        val trimmed = line.trim()
        if (trimmed.isEmpty()) return null

        // Split off at most six columns; the pathname (sixth) may contain spaces.
        val parts = trimmed.split(Regex("\\s+"), limit = 6)
        if (parts.size < 5) return null

        val range = parts[0].split('-')
        if (range.size != 2) return null
        val start = range[0].toLongOrNull(16) ?: return null
        val end = range[1].toLongOrNull(16) ?: return null
        if (end < start) return null

        val perms = parts[1]
        if (perms.length < 4) return null

        val path = if (parts.size == 6) parts[5].trim() else ""

        return MemoryRegion(
            start = start,
            end = end,
            read = perms[0] == 'r',
            write = perms[1] == 'w',
            execute = perms[2] == 'x',
            path = path
        )
    }
}
