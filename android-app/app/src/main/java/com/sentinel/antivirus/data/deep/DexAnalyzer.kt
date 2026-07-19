package com.sentinel.antivirus.data.deep

/**
 * Structural facts read out of a DEX file's reference tables.
 *
 * The difference from string extraction matters. A string search finds
 * `sendTextMessage` wherever those characters appear — in a log message, a
 * comment left in a resource, a class name that merely mentions SMS. This reads
 * the **method reference table**, which is the list of methods the code actually
 * links against. A hit here means the app genuinely calls that API.
 */
data class DexStructure(
    /** Fully-qualified API calls to code the app does not define, e.g.
     *  `Landroid/telephony/SmsManager;->sendTextMessage`. */
    val apiCalls: Set<String>,
    /** Class descriptors this DEX defines itself. */
    val definedClasses: Set<String>,
    /** Every class descriptor referenced, defined or not. */
    val referencedClasses: Set<String>,
    val methodRefCount: Int,
    val definedClassCount: Int,
    /** False when the DEX could not be walked. Absent evidence, not clean evidence. */
    val complete: Boolean
) {
    companion object {
        val FAILED = DexStructure(emptySet(), emptySet(), emptySet(), 0, 0, complete = false)
    }

    /** True when any referenced API matches [needle] (substring, case-insensitive). */
    fun callsApi(needle: String): Boolean {
        val n = needle.lowercase()
        return apiCalls.any { it.lowercase().contains(n) }
    }
}

/**
 * Parses a DEX file's type, string and method tables to recover what the code
 * actually calls.
 *
 * A DEX addresses everything by index into fixed-size tables, so resolving a
 * method reference is three lookups:
 *
 * ```
 * method_ids[i].class_idx -> type_ids[] -> string_ids[] -> "Landroid/telephony/SmsManager;"
 * method_ids[i].name_idx  ------------->  string_ids[] -> "sendTextMessage"
 * ```
 *
 * Anything referenced but **not** defined in `class_defs` is by definition
 * external — the framework, or a bundled library. That is the set worth
 * inspecting: an app's calls out into Android.
 *
 * Written against the documented Dalvik format with no dependency, and every
 * read is bounds-checked because this parses hostile input.
 *
 * Scope, honestly: this resolves *references*, not control flow. It proves the
 * app links against an API; it does not prove the call is reachable, nor track
 * data from a source to a sink. Instruction decoding and call graphs remain
 * future work.
 */
object DexAnalyzer {

    // Header offsets, from the Dalvik executable format specification.
    private const val TYPE_IDS_SIZE = 0x40
    private const val TYPE_IDS_OFF = 0x44
    private const val METHOD_IDS_SIZE = 0x58
    private const val METHOD_IDS_OFF = 0x5C
    private const val CLASS_DEFS_SIZE = 0x60
    private const val CLASS_DEFS_OFF = 0x64
    private const val HEADER_MIN = 112

    private const val METHOD_ID_SIZE = 8   // class_idx u2, proto_idx u2, name_idx u4
    private const val CLASS_DEF_SIZE = 32  // class_idx is the first u4

    /** Caps sized to reject crafted counts, not to limit real apps. */
    private const val MAX_TYPES = 100_000
    private const val MAX_METHODS = 300_000
    private const val MAX_CLASSES = 100_000

    fun analyze(bytes: ByteArray): DexStructure {
        if (!DexStrings.isDex(bytes)) return DexStructure.FAILED

        val strings = DexStrings.stringTable(bytes)
        if (strings.isEmpty()) return DexStructure.FAILED

        val types = readTypeDescriptors(bytes, strings) ?: return DexStructure.FAILED
        val defined = readDefinedClasses(bytes, types)

        val methodCount = readU4(bytes, METHOD_IDS_SIZE)
        val methodOff = readU4(bytes, METHOD_IDS_OFF)
        if (methodCount <= 0 || methodCount > MAX_METHODS) return DexStructure.FAILED
        if (methodOff < HEADER_MIN || methodOff + methodCount.toLong() * METHOD_ID_SIZE > bytes.size) {
            return DexStructure.FAILED
        }

        val apiCalls = LinkedHashSet<String>()
        val referenced = LinkedHashSet<String>()

        for (i in 0 until methodCount) {
            val p = methodOff + i * METHOD_ID_SIZE
            val classIdx = readU2(bytes, p)
            val nameIdx = readU4(bytes, p + 4)

            val owner = types.getOrNull(classIdx) ?: continue
            referenced.add(owner)

            // Only calls *out* of the app are interesting. A method the app also
            // defines is its own code, not an Android capability it reached for.
            if (owner in defined) continue

            val name = strings.getOrNull(nameIdx) ?: continue
            apiCalls.add("$owner->$name")
        }

        return DexStructure(
            apiCalls = apiCalls,
            definedClasses = defined,
            referencedClasses = referenced,
            methodRefCount = methodCount,
            definedClassCount = defined.size,
            complete = true
        )
    }

    /** type_ids: each entry is a u4 index into the string table. */
    private fun readTypeDescriptors(bytes: ByteArray, strings: List<String?>): List<String?>? {
        val count = readU4(bytes, TYPE_IDS_SIZE)
        val off = readU4(bytes, TYPE_IDS_OFF)
        if (count <= 0 || count > MAX_TYPES) return null
        if (off < HEADER_MIN || off + count.toLong() * 4 > bytes.size) return null

        return List(count) { i -> strings.getOrNull(readU4(bytes, off + i * 4)) }
    }

    /** class_defs: 32-byte records whose first u4 is an index into type_ids. */
    private fun readDefinedClasses(bytes: ByteArray, types: List<String?>): Set<String> {
        val count = readU4(bytes, CLASS_DEFS_SIZE)
        val off = readU4(bytes, CLASS_DEFS_OFF)
        if (count <= 0 || count > MAX_CLASSES) return emptySet()
        if (off < HEADER_MIN || off + count.toLong() * CLASS_DEF_SIZE > bytes.size) return emptySet()

        val out = LinkedHashSet<String>(count.coerceAtMost(4096))
        for (i in 0 until count) {
            types.getOrNull(readU4(bytes, off + i * CLASS_DEF_SIZE))?.let(out::add)
        }
        return out
    }

    /** Little-endian u4, clamped into Int range. -1 signals an unusable read. */
    private fun readU4(b: ByteArray, off: Int): Int {
        if (off < 0 || off + 4 > b.size) return -1
        val v = (b[off].toLong() and 0xFF) or
            ((b[off + 1].toLong() and 0xFF) shl 8) or
            ((b[off + 2].toLong() and 0xFF) shl 16) or
            ((b[off + 3].toLong() and 0xFF) shl 24)
        // A DEX larger than 2 GB is not a thing we will parse.
        return if (v in 0..Int.MAX_VALUE.toLong()) v.toInt() else -1
    }

    private fun readU2(b: ByteArray, off: Int): Int {
        if (off < 0 || off + 2 > b.size) return -1
        return (b[off].toInt() and 0xFF) or ((b[off + 1].toInt() and 0xFF) shl 8)
    }
}
