package com.sentinel.antivirus.data.deep

/**
 * Reads the string table out of a `classes.dex` file.
 *
 * This is the doorway to every heuristic worth having. A hash only recognises
 * malware someone has already catalogued — change one byte and the fingerprint
 * is worthless. What an app *does* survives recompilation, and almost all of it
 * shows up here: every class name, method name, URL, and reflection target an
 * app references is a string in this table.
 *
 * Parsed by hand rather than with a library: the format is fixed and documented,
 * and this needs to run inside the app on an APK the user picked, where no
 * desktop tooling exists.
 *
 * Layout used (see the Dalvik executable format spec):
 * ```
 * offset 0   magic "dex\n0XY\0"
 * offset 56  string_ids_size   (u4, count)
 * offset 60  string_ids_off    (u4, offset to the id table)
 *
 * each id    u4 offset -> string_data_item
 * data item  uleb128 utf16_length, then MUTF-8 bytes, then 0x00
 * ```
 *
 * Everything is bounds-checked and capped: this parses attacker-controlled bytes,
 * and a malformed DEX must fail closed rather than hang or crash the scanner.
 */
internal object DexStrings {

    private val MAGIC = byteArrayOf(0x64, 0x65, 0x78, 0x0A) // "dex\n"

    private const val STRING_IDS_SIZE_OFF = 56
    private const val STRING_IDS_OFF_OFF = 60
    private const val HEADER_MIN = 112

    /** Refuse absurd tables rather than allocating for a crafted count. */
    private const val MAX_STRINGS = 200_000
    private const val MAX_STRING_LEN = 8 * 1024

    fun isDex(bytes: ByteArray): Boolean =
        bytes.size >= HEADER_MIN && MAGIC.indices.all { bytes[it] == MAGIC[it] }

    /**
     * Every string in the table, deduplicated. Empty when [bytes] is not a DEX
     * or is too damaged to walk — an unreadable DEX yields no evidence, which
     * callers must treat as "unknown", never as "nothing suspicious".
     */
    fun extract(bytes: ByteArray, limit: Int = MAX_STRINGS): Set<String> {
        if (!isDex(bytes)) return emptySet()

        val count = readU4(bytes, STRING_IDS_SIZE_OFF).toInt()
        val tableOff = readU4(bytes, STRING_IDS_OFF_OFF).toInt()
        if (count <= 0 || count > MAX_STRINGS) return emptySet()
        if (tableOff < HEADER_MIN || tableOff + count * 4L > bytes.size) return emptySet()

        val out = LinkedHashSet<String>(minOf(count, limit).coerceAtLeast(16))
        for (i in 0 until minOf(count, limit)) {
            val dataOff = readU4(bytes, tableOff + i * 4).toInt()
            if (dataOff <= 0 || dataOff >= bytes.size) continue
            readStringData(bytes, dataOff)?.let(out::add)
        }
        return out
    }

    /**
     * The string table **by index**, which the structural analysis needs.
     *
     * [extract] returns a deduplicated set, which is right for "does this string
     * appear anywhere" but useless for resolving a reference: the DEX tables
     * address strings by position, so index 412 must still be index 412.
     * A null entry means that slot could not be read.
     */
    fun stringTable(bytes: ByteArray, limit: Int = MAX_STRINGS): List<String?> {
        if (!isDex(bytes)) return emptyList()

        val count = readU4(bytes, STRING_IDS_SIZE_OFF).toInt()
        val tableOff = readU4(bytes, STRING_IDS_OFF_OFF).toInt()
        if (count <= 0 || count > MAX_STRINGS) return emptyList()
        if (tableOff < HEADER_MIN || tableOff + count * 4L > bytes.size) return emptyList()

        val n = minOf(count, limit)
        return List(n) { i ->
            val dataOff = readU4(bytes, tableOff + i * 4).toInt()
            if (dataOff <= 0 || dataOff >= bytes.size) null else readStringData(bytes, dataOff)
        }
    }

    /** uleb128 length, then MUTF-8 bytes up to a NUL. */
    private fun readStringData(bytes: ByteArray, offset: Int): String? {
        var p = offset
        var shift = 0
        var utf16Len = 0
        // uleb128: 7 bits per byte, high bit continues. Cap at 5 bytes -- more
        // than that is malformed, and looping on it is a hang.
        while (shift <= 28 && p < bytes.size) {
            val b = bytes[p++].toInt()
            utf16Len = utf16Len or ((b and 0x7F) shl shift)
            if (b and 0x80 == 0) break
            shift += 7
        }
        if (utf16Len <= 0 || utf16Len > MAX_STRING_LEN) return null

        val start = p
        while (p < bytes.size && bytes[p] != 0.toByte()) p++
        if (p >= bytes.size) return null // unterminated: refuse it

        return try {
            // MUTF-8 differs from UTF-8 for NUL and supplementary characters.
            // Neither matters for the identifiers and URLs we look for, and
            // decoding as UTF-8 keeps this dependency-free.
            String(bytes, start, p - start, Charsets.UTF_8)
        } catch (_: Exception) {
            null
        }
    }

    private fun readU4(b: ByteArray, off: Int): Long {
        if (off + 4 > b.size) return -1
        // DEX is little-endian on every Android target.
        return (b[off].toLong() and 0xFF) or
            ((b[off + 1].toLong() and 0xFF) shl 8) or
            ((b[off + 2].toLong() and 0xFF) shl 16) or
            ((b[off + 3].toLong() and 0xFF) shl 24)
    }
}
