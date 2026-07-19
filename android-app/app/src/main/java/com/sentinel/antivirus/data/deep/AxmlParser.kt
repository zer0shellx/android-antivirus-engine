package com.sentinel.antivirus.data.deep

/**
 * One XML element recovered from a compiled manifest, with its attributes.
 *
 * Attribute values are already resolved to strings — a caller should never have
 * to know that `exported="true"` was stored as a typed boolean while
 * `name="..."` was a string-pool index.
 */
data class AxmlElement(
    val name: String,
    val attributes: Map<String, String>,
    /** Nesting depth, so `<action>` can be tied to the `<activity>` above it. */
    val depth: Int
) {
    fun attr(key: String): String? = attributes[key]
    fun boolAttr(key: String): Boolean = attributes[key]?.equals("true", ignoreCase = true) == true
}

/**
 * Parser for Android's binary XML format.
 *
 * `AndroidManifest.xml` inside an APK is not text — it is compiled into a chunked
 * binary form, which is why reading it with a normal XML parser returns nothing.
 * Without this, every manifest fact has to be taken from `PackageManager`, which
 * only works for apps that are *already installed*. Parsing it directly is what
 * lets a downloaded APK be analysed before anyone installs it.
 *
 * The format is a sequence of chunks:
 *
 * ```
 * 0x0003  file header
 * 0x0001  string pool     all text in the document
 * 0x0180  resource map    attribute name -> framework resource id
 * 0x0102  start element   name + attributes
 * 0x0103  end element
 * ```
 *
 * Implemented from the documented AOSP `ResourceTypes.h` layout with no
 * dependency. Every read is bounds-checked: this parses attacker-controlled
 * bytes, and a malformed manifest must yield nothing rather than crash a scan.
 */
object AxmlParser {

    private const val MAGIC = 0x00080003

    private const val CHUNK_STRING_POOL = 0x0001
    private const val CHUNK_START_ELEMENT = 0x0102
    private const val CHUNK_END_ELEMENT = 0x0103

    private const val UTF8_FLAG = 1 shl 8
    private const val ATTRIBUTE_SIZE = 20

    /** chunk header (8) + lineNumber (4) + comment (4). attrExt starts here. */
    private const val NODE_HEADER_SIZE = 16

    // Typed value kinds we can render. Anything else becomes a raw number,
    // which is still useful for a rule that only checks presence.
    private const val TYPE_REFERENCE = 0x01
    private const val TYPE_STRING = 0x03
    private const val TYPE_INT_DEC = 0x10
    private const val TYPE_INT_HEX = 0x11
    private const val TYPE_INT_BOOLEAN = 0x12

    private const val MAX_STRINGS = 100_000
    private const val MAX_ELEMENTS = 20_000
    private const val MAX_ATTRS = 256

    fun isBinaryXml(bytes: ByteArray): Boolean =
        bytes.size >= 8 && readU4(bytes, 0) == MAGIC

    /**
     * Every element in document order, or an empty list when the file cannot be
     * walked. Empty means "we learned nothing", never "there is nothing".
     */
    fun parse(bytes: ByteArray): List<AxmlElement> {
        if (!isBinaryXml(bytes)) return emptyList()

        val strings = readStringPool(bytes) ?: return emptyList()
        val out = ArrayList<AxmlElement>(64)
        var depth = 0

        // Walk the chunks after the 8-byte file header.
        var p = 8
        while (p + 8 <= bytes.size && out.size < MAX_ELEMENTS) {
            val type = readU2(bytes, p)
            val size = readU4(bytes, p + 4)
            // A non-advancing or out-of-range chunk size would loop forever.
            if (size < 8 || p + size > bytes.size) break

            when (type) {
                CHUNK_START_ELEMENT -> {
                    readElement(bytes, p, strings, depth)?.let(out::add)
                    depth++
                }
                CHUNK_END_ELEMENT -> if (depth > 0) depth--
            }
            p += size
        }
        return out
    }

    private fun readElement(
        bytes: ByteArray,
        offset: Int,
        strings: List<String?>,
        depth: Int
    ): AxmlElement? {
        // header(8) line(4) comment(4) ns(4) name(4) attrStart(2) attrSize(2) attrCount(2)
        val nameIdx = readU4(bytes, offset + 20)
        val name = strings.getOrNull(nameIdx) ?: return null

        val attrStart = readU2(bytes, offset + 24)
        val attrCount = readU2(bytes, offset + 28)
        if (attrCount < 0 || attrCount > MAX_ATTRS) return AxmlElement(name, emptyMap(), depth)

        val attrs = LinkedHashMap<String, String>(attrCount.coerceAtLeast(1))
        // attributeStart is measured from the start of the attrExt struct, which
        // follows the 8-byte chunk header plus lineNumber and comment -- not from
        // the chunk start. Reading it as chunk-relative lands 16 bytes short and
        // silently yields no attributes at all.
        val base = offset + NODE_HEADER_SIZE + attrStart
        for (i in 0 until attrCount) {
            val a = base + i * ATTRIBUTE_SIZE
            if (a + ATTRIBUTE_SIZE > bytes.size) break

            val attrName = strings.getOrNull(readU4(bytes, a + 4)) ?: continue
            val rawValueIdx = readU4(bytes, a + 8)
            val dataType = bytes.getOrNull(a + 15)?.toInt()?.and(0xFF) ?: continue
            val data = readU4(bytes, a + 16)

            val value = when {
                // A raw string is present for TYPE_STRING and is the truest text.
                rawValueIdx >= 0 && strings.getOrNull(rawValueIdx) != null -> strings[rawValueIdx]!!
                dataType == TYPE_STRING -> strings.getOrNull(data) ?: continue
                dataType == TYPE_INT_BOOLEAN -> if (data != 0) "true" else "false"
                dataType == TYPE_INT_DEC -> data.toString()
                dataType == TYPE_INT_HEX -> "0x${Integer.toHexString(data)}"
                // A reference points into resources we do not have; keep the id so
                // presence can still be tested.
                dataType == TYPE_REFERENCE -> "@$data"
                else -> data.toString()
            }
            attrs[attrName] = value
        }
        return AxmlElement(name, attrs, depth)
    }

    /**
     * The string pool, by index. Handles both the UTF-8 and UTF-16 encodings —
     * manifests use either depending on the build tooling, and guessing wrong
     * yields mojibake rather than a clean failure.
     */
    private fun readStringPool(bytes: ByteArray): List<String?>? {
        var p = 8
        while (p + 8 <= bytes.size) {
            val type = readU2(bytes, p)
            val size = readU4(bytes, p + 4)
            if (size < 8 || p + size > bytes.size) return null
            if (type == CHUNK_STRING_POOL) return parseStringPool(bytes, p, size)
            p += size
        }
        return null
    }

    private fun parseStringPool(bytes: ByteArray, offset: Int, chunkSize: Int): List<String?>? {
        val count = readU4(bytes, offset + 8)
        val flags = readU4(bytes, offset + 16)
        val stringsStart = readU4(bytes, offset + 20)
        if (count < 0 || count > MAX_STRINGS) return null

        val indexBase = offset + 28
        if (indexBase + count * 4L > bytes.size) return null

        val utf8 = (flags and UTF8_FLAG) != 0
        val dataBase = offset + stringsStart
        if (dataBase < 0 || dataBase > bytes.size) return null

        return List(count) { i ->
            val strOff = readU4(bytes, indexBase + i * 4)
            val at = dataBase + strOff
            if (strOff < 0 || at < 0 || at >= bytes.size || at >= offset + chunkSize) null
            else if (utf8) readUtf8(bytes, at) else readUtf16(bytes, at)
        }
    }

    /** UTF-8 pool: uleb-ish u16 char count, then u16 byte count, then bytes. */
    private fun readUtf8(bytes: ByteArray, offset: Int): String? {
        var p = offset
        // Both lengths use a high-bit continuation for values over 0x7F.
        if (p >= bytes.size) return null
        if ((bytes[p].toInt() and 0x80) != 0) p++
        p++
        if (p >= bytes.size) return null
        var byteLen = bytes[p].toInt() and 0xFF
        if ((byteLen and 0x80) != 0) {
            if (p + 1 >= bytes.size) return null
            byteLen = ((byteLen and 0x7F) shl 8) or (bytes[p + 1].toInt() and 0xFF)
            p++
        }
        p++
        if (byteLen < 0 || p + byteLen > bytes.size) return null
        return runCatching { String(bytes, p, byteLen, Charsets.UTF_8) }.getOrNull()
    }

    /** UTF-16 pool: u16 char count, then that many little-endian code units. */
    private fun readUtf16(bytes: ByteArray, offset: Int): String? {
        if (offset + 2 > bytes.size) return null
        var charLen = readU2(bytes, offset)
        var p = offset + 2
        if ((charLen and 0x8000) != 0) {
            if (p + 2 > bytes.size) return null
            charLen = ((charLen and 0x7FFF) shl 16) or readU2(bytes, p)
            p += 2
        }
        val byteLen = charLen * 2
        if (charLen < 0 || p + byteLen > bytes.size) return null
        return runCatching { String(bytes, p, byteLen, Charsets.UTF_16LE) }.getOrNull()
    }

    private fun readU4(b: ByteArray, off: Int): Int {
        if (off < 0 || off + 4 > b.size) return -1
        val v = (b[off].toLong() and 0xFF) or
            ((b[off + 1].toLong() and 0xFF) shl 8) or
            ((b[off + 2].toLong() and 0xFF) shl 16) or
            ((b[off + 3].toLong() and 0xFF) shl 24)
        return if (v in 0..Int.MAX_VALUE.toLong()) v.toInt() else -1
    }

    private fun readU2(b: ByteArray, off: Int): Int {
        if (off < 0 || off + 2 > b.size) return -1
        return (b[off].toInt() and 0xFF) or ((b[off + 1].toInt() and 0xFF) shl 8)
    }
}
