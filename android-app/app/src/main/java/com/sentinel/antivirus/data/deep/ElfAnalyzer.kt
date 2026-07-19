package com.sentinel.antivirus.data.deep

/**
 * What a native library imports and exports.
 *
 * Native code is the blind spot of a Java-level scanner: `System.loadLibrary`
 * hands control to compiled machine code that no DEX analysis can see. The
 * dynamic symbol table is the one thing an ELF must publish in the clear —
 * it is how the loader resolves calls at runtime — so it survives obfuscation
 * that defeats everything else.
 */
data class NativeEvidence(
    /** Functions the library calls out to, e.g. `execve`, `socket`, `dlopen`. */
    val importedSymbols: Set<String> = emptySet(),
    /** Functions it publishes, including JNI entry points. */
    val exportedSymbols: Set<String> = emptySet(),
    /** Shared objects it links against, e.g. `libc.so`, `liblog.so`. */
    val neededLibraries: Set<String> = emptySet(),
    /** ELF machine type, e.g. `arm64`, `arm`, `x86_64`. */
    val architecture: String? = null,
    /** Libraries analysed; a multi-ABI APK ships the same code several times. */
    val librariesAnalysed: Int = 0,
    /** False when no ELF could be parsed. Absent evidence, not clean evidence. */
    val complete: Boolean = false
) {
    fun imports(name: String): Boolean =
        importedSymbols.any { it.equals(name, ignoreCase = true) }

    fun importsAny(names: Collection<String>): Boolean = names.any { imports(it) }

    /** Merge two libraries' evidence -- an APK usually ships one per ABI. */
    operator fun plus(other: NativeEvidence) = NativeEvidence(
        importedSymbols = importedSymbols + other.importedSymbols,
        exportedSymbols = exportedSymbols + other.exportedSymbols,
        neededLibraries = neededLibraries + other.neededLibraries,
        architecture = architecture ?: other.architecture,
        librariesAnalysed = librariesAnalysed + other.librariesAnalysed,
        complete = complete || other.complete
    )

    companion object {
        val NONE = NativeEvidence()
    }
}

/**
 * Parses ELF shared objects to recover their dynamic symbols.
 *
 * Walks the section headers to find `.dynsym` and `.dynstr`, then reads the
 * symbol table. Undefined symbols (section index 0) are imports — functions the
 * library expects the loader to supply — while defined ones are exports.
 *
 * Handles 32- and 64-bit, little- and big-endian, because an APK ships one
 * library per ABI and they are not all the same shape.
 *
 * Written against the documented ELF layout with no dependency. Every read is
 * bounds-checked: this parses attacker-controlled bytes.
 */
object ElfAnalyzer {

    private val MAGIC = byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte())

    private const val SHT_DYNSYM = 11
    private const val SHT_SYMTAB = 2
    private const val SHT_DYNAMIC = 6

    private const val DT_NEEDED = 1L

    private const val MAX_SECTIONS = 512
    private const val MAX_SYMBOLS = 60_000

    private val MACHINES = mapOf(
        0x28 to "arm", 0xB7 to "arm64", 0x03 to "x86", 0x3E to "x86_64",
        0x08 to "mips", 0xF3 to "riscv"
    )

    fun isElf(bytes: ByteArray): Boolean =
        bytes.size >= 64 && MAGIC.indices.all { bytes[it] == MAGIC[it] }

    fun analyze(bytes: ByteArray): NativeEvidence {
        if (!isElf(bytes)) return NativeEvidence.NONE

        return runCatching { parse(bytes) }.getOrDefault(NativeEvidence.NONE)
    }

    private fun parse(b: ByteArray): NativeEvidence {
        val is64 = b[4].toInt() == 2
        val little = b[5].toInt() == 1
        val r = Reader(b, little, is64)

        val machine = r.u2(0x12)
        // Section header table: offset, entry size, count, and the index of the
        // section holding section *names*.
        val shoff = if (is64) r.u8(0x28) else r.u4(0x20).toLong()
        val shentsize = r.u2(if (is64) 0x3A else 0x2E)
        val shnum = r.u2(if (is64) 0x3C else 0x30)

        if (shoff <= 0 || shnum <= 0 || shnum > MAX_SECTIONS || shentsize <= 0) {
            return NativeEvidence.NONE
        }
        if (shoff + shnum.toLong() * shentsize > b.size) return NativeEvidence.NONE

        // Locate the symbol table and its string table by walking sections.
        var symOff = 0L; var symSize = 0L; var symEntSize = 0L; var symLink = 0
        var dynOff = 0L; var dynSize = 0L; var dynLink = 0
        val sections = ArrayList<LongArray>(shnum)

        for (i in 0 until shnum) {
            val s = shoff + i.toLong() * shentsize
            val type = r.u4(s + 4)
            val offset = if (is64) r.u8(s + 0x18) else r.u4(s + 0x10).toLong()
            val size = if (is64) r.u8(s + 0x20) else r.u4(s + 0x14).toLong()
            val link = r.u4(s + if (is64) 0x28 else 0x18)
            val entSize = if (is64) r.u8(s + 0x38) else r.u4(s + 0x24).toLong()
            sections.add(longArrayOf(type.toLong(), offset, size, link.toLong(), entSize))

            when (type) {
                // Prefer .dynsym: it is what the loader uses, and a stripped
                // library keeps it even after .symtab is discarded.
                SHT_DYNSYM -> if (symOff == 0L) {
                    symOff = offset; symSize = size; symEntSize = entSize; symLink = link
                }
                SHT_SYMTAB -> if (symOff == 0L) {
                    symOff = offset; symSize = size; symEntSize = entSize; symLink = link
                }
                SHT_DYNAMIC -> {
                    dynOff = offset; dynSize = size; dynLink = link
                }
            }
        }

        val imports = LinkedHashSet<String>()
        val exports = LinkedHashSet<String>()

        if (symOff > 0 && symEntSize > 0 && symLink in 0 until shnum) {
            val strTab = sections[symLink]
            readSymbols(r, b, symOff, symSize, symEntSize, strTab[1], strTab[2], is64, imports, exports)
        }

        val needed = if (dynOff > 0 && dynLink in 0 until shnum) {
            val strTab = sections[dynLink]
            readNeeded(r, b, dynOff, dynSize, strTab[1], strTab[2], is64)
        } else emptySet()

        if (imports.isEmpty() && exports.isEmpty() && needed.isEmpty()) return NativeEvidence.NONE

        return NativeEvidence(
            importedSymbols = imports,
            exportedSymbols = exports,
            neededLibraries = needed,
            architecture = MACHINES[machine] ?: "unknown($machine)",
            librariesAnalysed = 1,
            complete = true
        )
    }

    /** Symbol entries: 16 bytes on 32-bit, 24 on 64-bit, differently ordered. */
    private fun readSymbols(
        r: Reader, b: ByteArray,
        off: Long, size: Long, entSize: Long,
        strOff: Long, strSize: Long,
        is64: Boolean,
        imports: MutableSet<String>, exports: MutableSet<String>
    ) {
        val count = minOf(size / entSize, MAX_SYMBOLS.toLong())
        for (i in 0 until count) {
            val s = off + i * entSize
            if (s + entSize > b.size) break

            val nameOff = r.u4(s)
            // st_shndx == 0 (SHN_UNDEF) means the symbol is not defined here, so
            // the library imports it from elsewhere. That is the interesting set.
            val shndx = if (is64) r.u2(s + 6) else r.u2(s + 14)
            val name = readStr(b, strOff + nameOff, strOff + strSize) ?: continue
            if (name.isEmpty()) continue

            if (shndx == 0) imports.add(name) else exports.add(name)
        }
    }

    /** DT_NEEDED entries in .dynamic name the shared objects this one links against. */
    private fun readNeeded(
        r: Reader, b: ByteArray,
        off: Long, size: Long,
        strOff: Long, strSize: Long,
        is64: Boolean
    ): Set<String> {
        val entSize = if (is64) 16L else 8L
        val out = LinkedHashSet<String>()
        val count = minOf(size / entSize, 4096L)
        for (i in 0 until count) {
            val s = off + i * entSize
            if (s + entSize > b.size) break
            val tag = if (is64) r.u8(s) else r.u4(s).toLong()
            if (tag == 0L) break // DT_NULL terminates the table
            if (tag != DT_NEEDED) continue
            val valOff = if (is64) r.u8(s + 8) else r.u4(s + 4).toLong()
            readStr(b, strOff + valOff, strOff + strSize)?.let { if (it.isNotEmpty()) out.add(it) }
        }
        return out
    }

    /** NUL-terminated string, bounded by the string table it lives in. */
    private fun readStr(b: ByteArray, start: Long, limit: Long): String? {
        if (start < 0 || start >= b.size || start >= limit) return null
        var end = start.toInt()
        val cap = minOf(limit, b.size.toLong()).toInt()
        while (end < cap && b[end] != 0.toByte()) end++
        if (end <= start) return ""
        return runCatching {
            String(b, start.toInt(), end - start.toInt(), Charsets.UTF_8)
        }.getOrNull()
    }

    /** Endian- and width-aware reads, all bounds-checked. */
    private class Reader(val b: ByteArray, val little: Boolean, val is64: Boolean) {
        fun u2(off: Long): Int {
            val o = off.toInt()
            if (off < 0 || o + 2 > b.size) return 0
            val a = b[o].toInt() and 0xFF
            val c = b[o + 1].toInt() and 0xFF
            return if (little) a or (c shl 8) else (a shl 8) or c
        }

        fun u4(off: Long): Int {
            val o = off.toInt()
            if (off < 0 || o + 4 > b.size) return 0
            val x = IntArray(4) { b[o + it].toInt() and 0xFF }
            return if (little) x[0] or (x[1] shl 8) or (x[2] shl 16) or (x[3] shl 24)
            else (x[0] shl 24) or (x[1] shl 16) or (x[2] shl 8) or x[3]
        }

        fun u8(off: Long): Long {
            val o = off.toInt()
            if (off < 0 || o + 8 > b.size) return 0
            var v = 0L
            if (little) for (i in 7 downTo 0) v = (v shl 8) or (b[o + i].toLong() and 0xFF)
            else for (i in 0..7) v = (v shl 8) or (b[o + i].toLong() and 0xFF)
            // A negative value here means a corrupt or hostile header.
            return if (v < 0) 0 else v
        }
    }
}
