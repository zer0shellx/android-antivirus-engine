package com.sentinel.antivirus.data.runtime

import com.sentinel.antivirus.data.deep.DexStrings
import com.sentinel.antivirus.data.deep.IocEvidence
import com.sentinel.antivirus.data.deep.IocExtractor

/**
 * A patch of live memory that should not contain what it does.
 *
 * The [detail] is written for a human reading a report — it names the address
 * and what was found, so a finding can be checked rather than taken on faith.
 */
data class MemoryFinding(val kind: String, val address: String, val detail: String)

/**
 * What scanning a process's live memory turned up.
 *
 * [scanned] is the honest gate, as everywhere else in this engine: false means
 * the memory could not be read — no root, the process gone, access denied — and
 * the counts are meaningless. It must never be read as "memory is clean".
 *
 * The headline is [unpackedDex]. Static analysis is blind to code that arrives
 * packed or is downloaded and loaded at runtime; that code has to become a real
 * DEX image in memory to run, and one sitting in a region with no file behind it
 * is the single strongest thing a memory scan can find — proof the app runs code
 * that was never in the APK anyone reviewed.
 */
data class MemoryEvidence(
    val scanned: Boolean = false,
    /** DEX images found in memory that no file on disk backs. */
    val unpackedDex: Int = 0,
    /** ELF images in anonymous memory: injected or unpacked native code. */
    val injectedElf: Int = 0,
    /** Anonymous regions that are writable and executable at once. */
    val writableExecutable: Int = 0,
    /** Indicators of compromise recovered from the readable regions. */
    val ioc: IocEvidence = IocEvidence.NONE,
    /** The specific regions worth a human's attention. */
    val findings: List<MemoryFinding> = emptyList()
) {
    /** True when memory analysis saw something static analysis could not have. */
    val foundRuntimeCode: Boolean get() = scanned && (unpackedDex > 0 || injectedElf > 0)

    companion object {
        val NONE = MemoryEvidence()
    }
}

/** Supplies bytes from a target's address space. Injected so the scan is testable. */
interface MemoryReader {
    /** Bytes at [address], up to [size], or null if that range cannot be read. */
    fun read(address: Long, size: Int): ByteArray?
}

/**
 * Scans a process's mapped memory for code that was not in its APK.
 *
 * Deliberately free of any Android or root API: it is handed a list of regions
 * and a [MemoryReader], and it makes detection decisions. That is what lets the
 * whole detection core — the part that decides what is suspicious — be tested on
 * fabricated memory, with the root-only business of actually reading another
 * process's RAM kept behind the reader interface.
 */
object MemoryScanner {

    /** dex\n0 — the first five bytes of every DEX image, version digits aside. */
    private val DEX_MAGIC = byteArrayOf(0x64, 0x65, 0x78, 0x0A, 0x30)

    /** 0x7F E L F. */
    private val ELF_MAGIC = byteArrayOf(0x7F, 0x45, 0x4C, 0x46)

    /** Read this much of each region's head to identify it. */
    private const val MAGIC_BYTES = 16

    /** How much of a suspicious region to pull for string recovery. */
    private const val STRINGS_SAMPLE = 512 * 1024

    /** Caps, because a process can have thousands of mappings. */
    private const val MAX_REGIONS = 4_000
    private const val MAX_STRING_REGIONS = 64
    private const val MAX_FINDINGS = 40

    /** A region below this is a guard page or a stub, not a payload. */
    private const val MIN_PAYLOAD_BYTES = 256L

    /** Regions larger than this are not read whole; only their head is sampled. */
    private const val MAX_REGION_BYTES = 256L * 1024 * 1024

    fun scan(regions: List<MemoryRegion>, reader: MemoryReader): MemoryEvidence {
        if (regions.isEmpty()) return MemoryEvidence.NONE

        var unpackedDex = 0
        var injectedElf = 0
        var wx = 0
        val findings = ArrayList<MemoryFinding>()
        val recoveredStrings = LinkedHashSet<String>()
        var stringRegions = 0

        for (region in regions.take(MAX_REGIONS)) {
            if (!region.isReadable(MAX_REGION_BYTES) || region.size < MIN_PAYLOAD_BYTES) continue

            // A writable+executable anonymous page is the footprint of code
            // written then run. Counted, and reported, but not on its own damning
            // -- the ART JIT produces these legitimately.
            if (region.writableExecutable && region.anonymous) {
                wx++
                if (findings.size < MAX_FINDINGS) {
                    findings += MemoryFinding(
                        "w+x-region", hex(region.start),
                        "writable and executable anonymous memory (${region.size} bytes)"
                    )
                }
            }

            // Only anonymous memory can hide runtime-loaded code. File-backed
            // regions map a real `.so`/`.dex`/`.apk` on disk, which static
            // analysis already covers -- reading their bytes here would spend an
            // expensive privileged read to re-confirm what we can see for free.
            if (!region.anonymous) continue

            val magic = reader.read(region.start, MAGIC_BYTES) ?: continue

            when {
                // A DEX image is code the runtime will execute. In a region no
                // file backs, it was loaded after install -- the thing static
                // analysis structurally cannot see.
                startsWith(magic, DEX_MAGIC) -> {
                    unpackedDex++
                    if (findings.size < MAX_FINDINGS) {
                        findings += MemoryFinding(
                            "unpacked-dex", hex(region.start),
                            "DEX image in anonymous memory -- code not present in the APK"
                        )
                    }
                    if (stringRegions < MAX_STRING_REGIONS) {
                        stringRegions++
                        recoverStrings(region, reader, recoveredStrings)
                    }
                }

                startsWith(magic, ELF_MAGIC) -> {
                    injectedElf++
                    if (findings.size < MAX_FINDINGS) {
                        findings += MemoryFinding(
                            "injected-elf", hex(region.start),
                            "native code in anonymous memory"
                        )
                    }
                }
            }
        }

        val ioc = if (recoveredStrings.isEmpty()) IocEvidence.NONE
        else IocExtractor.extract(recoveredStrings)

        return MemoryEvidence(
            scanned = true,
            unpackedDex = unpackedDex,
            injectedElf = injectedElf,
            writableExecutable = wx,
            ioc = ioc,
            findings = findings
        )
    }

    /** Pulls a sample of a region and lifts its DEX string table, if any. */
    private fun recoverStrings(
        region: MemoryRegion,
        reader: MemoryReader,
        into: MutableSet<String>
    ) {
        val sample = reader.read(region.start, minOf(region.size, STRINGS_SAMPLE.toLong()).toInt())
            ?: return
        // The region begins with a DEX header, so the DEX parser can lift its
        // strings directly -- the same indicators a static scan would have read,
        // now recovered from the unpacked code the static scan never saw.
        if (DexStrings.isDex(sample)) into.addAll(DexStrings.extract(sample))
    }

    private fun startsWith(bytes: ByteArray, prefix: ByteArray): Boolean {
        if (bytes.size < prefix.size) return false
        for (i in prefix.indices) if (bytes[i] != prefix[i]) return false
        return true
    }

    private fun hex(address: Long): String = "0x" + java.lang.Long.toHexString(address)
}
