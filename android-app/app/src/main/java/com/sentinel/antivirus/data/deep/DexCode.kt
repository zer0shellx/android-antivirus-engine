package com.sentinel.antivirus.data.deep

/**
 * One decoded instruction, reduced to what taint tracking needs.
 *
 * The full Dalvik instruction set has 200-odd opcodes; almost none of them move
 * data in a way that matters to a source-to-sink search. So the walker keeps
 * only four shapes and reports every other opcode as [Other], which still has to
 * be counted because its *width* is what keeps the instruction pointer aligned.
 */
internal sealed interface DexInsn {
    /** A method call. [args] are the argument registers, in order. */
    class Invoke(
        val methodRef: String?,
        val args: IntArray,
        val isStatic: Boolean
    ) : DexInsn {
        // A plain class, not a data class: IntArray has reference equality, and
        // a generated equals() comparing it by identity would be quietly wrong.
        // Nothing compares Invokes for equality, so structural equality is not
        // needed; content is compared field by field in tests where it matters.
        override fun equals(other: Any?): Boolean =
            other is Invoke && methodRef == other.methodRef &&
                isStatic == other.isStatic && args.contentEquals(other.args)

        override fun hashCode(): Int =
            (methodRef.hashCode() * 31 + args.contentHashCode()) * 31 + isStatic.hashCode()
    }

    /** `move-result*`: captures the previous invoke's return into [dest]. */
    data class MoveResult(val dest: Int) : DexInsn

    /** `move*`: copies [src] into [dest] within the frame. */
    data class Move(val dest: Int, val src: Int) : DexInsn

    /** An opcode that writes a fresh constant/object into [dest], clearing it. */
    data class Clobber(val dest: Int) : DexInsn

    /** `return*` of a value in [reg]. return-void carries no register and is skipped. */
    data class Return(val reg: Int) : DexInsn
}

/**
 * A method's body: its register count, how many of those hold incoming
 * parameters, and its instruction stream.
 *
 * [paramCount] is what makes cross-method analysis possible. Dalvik places a
 * method's arguments in the *last* [paramCount] registers of its frame, so
 * knowing that count is how the analysis maps "argument 2 at the call site" to
 * "the value this method treats as its second parameter".
 */
internal data class DexMethod(
    val ref: String?,
    val registerCount: Int,
    val paramCount: Int,
    val instructions: List<DexInsn>
) {
    /** Register index where the incoming parameters begin. */
    val firstParamRegister: Int get() = registerCount - paramCount
}

/**
 * Walks a DEX file down to individual method bodies and decodes their bytecode.
 *
 * This is the layer [DexAnalyzer] deliberately stopped short of. That analyzer
 * resolves *references* — it proves the app links against `sendTextMessage`.
 * This one reads the instruction stream inside each method, which is what lets
 * [TaintAnalyzer] ask the harder question: does data from a sensitive source
 * actually reach a call that sends it out.
 *
 * The whole thing rests on one table. Dalvik instructions are variable width, so
 * the only way to read the second instruction is to know the length of the
 * first. Get one width wrong and every following opcode is read from the middle
 * of the previous instruction — the pointer desyncs and the decode is garbage.
 * [WIDTHS] is therefore transcribed from the Dalvik format spec in full, and the
 * three variable-length payload tables are sized explicitly rather than guessed.
 *
 * Every read is bounds-checked and every loop is capped: this walks bytes an
 * attacker chose, and a malformed method must end the walk, not the process.
 */
internal object DexCode {

    // Header offsets, from the Dalvik executable format specification.
    private const val TYPE_IDS_SIZE = 0x40
    private const val TYPE_IDS_OFF = 0x44
    private const val METHOD_IDS_SIZE = 0x58
    private const val METHOD_IDS_OFF = 0x5C
    private const val CLASS_DEFS_SIZE = 0x60
    private const val CLASS_DEFS_OFF = 0x64
    private const val HEADER_MIN = 112

    private const val METHOD_ID_SIZE = 8
    private const val CLASS_DEF_SIZE = 32
    private const val CLASS_DATA_OFF_IN_DEF = 24

    private const val MAX_TYPES = 100_000
    private const val MAX_METHODS = 300_000
    private const val MAX_CLASSES = 100_000

    /** Bounds on the walk itself, sized to reject crafted input, not real apps. */
    private const val MAX_METHODS_WALKED = 20_000
    private const val MAX_INSNS_PER_METHOD = 60_000
    private const val MAX_CODE_UNITS = 2_000_000

    // Invoke opcodes.
    private const val OP_INVOKE_VIRTUAL = 0x6E
    private const val OP_INVOKE_SUPER = 0x6F
    private const val OP_INVOKE_DIRECT = 0x70
    private const val OP_INVOKE_STATIC = 0x71
    private const val OP_INVOKE_INTERFACE = 0x72
    private const val OP_INVOKE_VIRTUAL_RANGE = 0x74
    private const val OP_INVOKE_SUPER_RANGE = 0x75
    private const val OP_INVOKE_DIRECT_RANGE = 0x76
    private const val OP_INVOKE_STATIC_RANGE = 0x77
    private const val OP_INVOKE_INTERFACE_RANGE = 0x78

    /**
     * Instruction width in 16-bit code units, indexed by opcode 0x00..0xFF.
     *
     * Transcribed from the Dalvik spec. Unused opcodes are width 1 so the walk
     * advances past them rather than stalling. Opcode 0x00 is width 1 here and
     * the payload pseudo-instructions (0x0100/0x0200/0x0300) are handled as a
     * special case, since their length lives in their own body.
     */
    private val WIDTHS = intArrayOf(
        // 0x00
        1, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 1, 1, 1, 1, 1,
        // 0x10
        1, 1, 1, 2, 3, 2, 2, 3, 5, 2, 2, 3, 2, 1, 1, 2,
        // 0x20
        2, 1, 2, 2, 3, 3, 3, 1, 1, 2, 3, 3, 3, 2, 2, 2,
        // 0x30
        2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1,
        // 0x40
        1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
        // 0x50
        2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
        // 0x60
        2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 3,
        // 0x70
        3, 3, 3, 1, 3, 3, 3, 3, 3, 1, 1, 1, 1, 1, 1, 1,
        // 0x80
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        // 0x90
        2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
        // 0xA0
        2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
        // 0xB0
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        // 0xC0
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        // 0xD0
        2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
        // 0xE0
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        // 0xF0
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 4, 4, 3, 3, 2, 2
    )

    /**
     * Every method body in the DEX, decoded. Empty when the file cannot be
     * walked — absence of evidence, never evidence of absence.
     */
    fun methods(bytes: ByteArray): List<DexMethod> {
        if (!DexStrings.isDex(bytes)) return emptyList()
        val strings = DexStrings.stringTable(bytes)
        if (strings.isEmpty()) return emptyList()
        val types = readTypes(bytes, strings) ?: return emptyList()
        val methodRefs = readMethodRefs(bytes, types, strings) ?: return emptyList()

        val classCount = readU4(bytes, CLASS_DEFS_SIZE)
        val classOff = readU4(bytes, CLASS_DEFS_OFF)
        if (classCount <= 0 || classCount > MAX_CLASSES) return emptyList()
        if (classOff < HEADER_MIN || classOff + classCount.toLong() * CLASS_DEF_SIZE > bytes.size) {
            return emptyList()
        }

        val out = ArrayList<DexMethod>()
        var walked = 0
        for (c in 0 until classCount) {
            if (walked >= MAX_METHODS_WALKED) break
            val dataOff = readU4(bytes, classOff + c * CLASS_DEF_SIZE + CLASS_DATA_OFF_IN_DEF)
            if (dataOff <= 0 || dataOff >= bytes.size) continue
            walked += readClassMethods(bytes, dataOff, methodRefs, out, MAX_METHODS_WALKED - walked)
        }
        return out
    }

    /** Resolve a method index against the table read for this DEX. */
    private fun refAt(refs: List<String?>, idx: Int): String? = refs.getOrNull(idx)

    /**
     * Decodes one class_data_item: its direct and virtual methods.
     *
     * The item is a run of uleb128 counts and records; method indices are stored
     * as deltas, so each is the running sum of the diffs before it. Returns how
     * many methods with a body were added, for the global cap.
     */
    private fun readClassMethods(
        bytes: ByteArray,
        offset: Int,
        methodRefs: List<String?>,
        out: MutableList<DexMethod>,
        budget: Int
    ): Int {
        val r = Uleb(bytes, offset)
        val staticFields = r.read()
        val instanceFields = r.read()
        val directMethods = r.read()
        val virtualMethods = r.read()
        if (r.failed) return 0
        if (staticFields < 0 || instanceFields < 0 || directMethods < 0 || virtualMethods < 0) return 0
        if (directMethods > MAX_METHODS || virtualMethods > MAX_METHODS) return 0

        // Field records come first and are skipped: two uleb128s each.
        repeat(staticFields) { r.read(); r.read() }
        repeat(instanceFields) { r.read(); r.read() }
        if (r.failed) return 0

        var added = 0
        for (group in 0 until 2) {
            val count = if (group == 0) directMethods else virtualMethods
            var methodIdx = 0
            for (m in 0 until count) {
                if (added >= budget) return added
                val diff = r.read()
                r.read() // access_flags
                val codeOff = r.read()
                if (r.failed || diff < 0 || codeOff < 0) return added
                methodIdx += diff
                if (codeOff == 0) continue // abstract or native: no body
                val ref = methodRefs.getOrNull(methodIdx)
                decodeCode(bytes, codeOff, ref, methodRefs)?.let { out.add(it); added++ }
            }
        }
        return added
    }

    /**
     * Reads a code_item and decodes its instruction stream.
     *
     * ```
     * u2 registers_size, u2 ins_size, u2 outs_size, u2 tries_size,
     * u4 debug_info_off, u4 insns_size, then insns_size u2 code units
     * ```
     */
    private fun decodeCode(
        bytes: ByteArray,
        offset: Int,
        ref: String?,
        refs: List<String?>
    ): DexMethod? {
        if (offset < HEADER_MIN || offset + 16 > bytes.size) return null
        val registers = readU2(bytes, offset)
        val ins = readU2(bytes, offset + 2) // ins_size: incoming parameter registers
        val insnsSize = readU4(bytes, offset + 12)
        if (registers < 0 || ins < 0 || ins > registers || insnsSize < 0 || insnsSize > MAX_CODE_UNITS) {
            return null
        }
        val insnsStart = offset + 16
        if (insnsStart + insnsSize.toLong() * 2 > bytes.size) return null

        val insns = ArrayList<DexInsn>()
        var cu = 0 // position in code units from insnsStart
        var count = 0
        while (cu < insnsSize && count < MAX_INSNS_PER_METHOD) {
            val base = insnsStart + cu * 2
            val opcode = bytes[base].toInt() and 0xFF

            // Payload tables sit inline in the stream and are sized by their own
            // body. Reading them as ordinary opcodes would desync everything
            // after them, so they are measured and skipped whole.
            if (opcode == 0x00) {
                val ident = readU2(bytes, base)
                val payloadUnits = payloadSize(bytes, base, ident)
                if (payloadUnits > 0) { cu += payloadUnits; count++; continue }
            }

            decodeOne(bytes, base, opcode, refs)?.let(insns::add)

            val width = WIDTHS[opcode]
            cu += if (width <= 0) 1 else width // never advance by zero
            count++
        }
        return DexMethod(ref, registers, ins, insns)
    }

    /** Decodes the opcodes taint cares about; null for everything else. */
    private fun decodeOne(bytes: ByteArray, base: Int, opcode: Int, refs: List<String?>): DexInsn? = when (opcode) {
        // move-result / -wide / -object: 11x, dest in the high byte.
        0x0A, 0x0B, 0x0C -> DexInsn.MoveResult(bytes[base + 1].toInt() and 0xFF)

        // return / -wide / -object: 11x, the returned register in the high byte.
        // return-void (0x0E) carries nothing and is left undecoded.
        0x0F, 0x10, 0x11 -> DexInsn.Return(bytes[base + 1].toInt() and 0xFF)

        // move / move-object / move-wide: 12x, dest low nibble, src high nibble.
        0x01, 0x04, 0x07 -> {
            val b = bytes[base + 1].toInt() and 0xFF
            DexInsn.Move(dest = b and 0x0F, src = (b shr 4) and 0x0F)
        }
        // move/from16 etc: 22x, dest is AA, src is BBBB.
        0x02, 0x05, 0x08 -> DexInsn.Move(bytes[base + 1].toInt() and 0xFF, readU2(bytes, base + 2))
        // move/16 etc: 32x, dest AAAA, src BBBB.
        0x03, 0x06, 0x09 -> DexInsn.Move(readU2(bytes, base + 2), readU2(bytes, base + 4))

        // Writes that overwrite a register with fresh, untainted content.
        0x12, 0x13, 0x14, 0x15 -> DexInsn.Clobber(bytes[base + 1].toInt() and 0x0F) // const/4 dest nibble
        0x1A, 0x1B, 0x1C, 0x22 -> DexInsn.Clobber(bytes[base + 1].toInt() and 0xFF) // const-string/class, new-instance

        OP_INVOKE_VIRTUAL, OP_INVOKE_SUPER, OP_INVOKE_DIRECT, OP_INVOKE_STATIC, OP_INVOKE_INTERFACE ->
            decodeInvoke35c(bytes, base, opcode, refs)
        OP_INVOKE_VIRTUAL_RANGE, OP_INVOKE_SUPER_RANGE, OP_INVOKE_DIRECT_RANGE,
        OP_INVOKE_STATIC_RANGE, OP_INVOKE_INTERFACE_RANGE ->
            decodeInvoke3rc(bytes, base, opcode, refs)

        else -> null
    }

    /** invoke-kind {vC, vD, vE, vF, vG}, meth@BBBB — up to five explicit args. */
    private fun decodeInvoke35c(bytes: ByteArray, base: Int, opcode: Int, refs: List<String?>): DexInsn? {
        val a = (bytes[base + 1].toInt() and 0xFF) shr 4
        val g = bytes[base + 1].toInt() and 0x0F
        val methodIdx = readU2(bytes, base + 2)
        val regsWord = readU2(bytes, base + 4)
        if (methodIdx < 0 || regsWord < 0) return null
        val c = regsWord and 0x0F
        val d = (regsWord shr 4) and 0x0F
        val e = (regsWord shr 8) and 0x0F
        val f = (regsWord shr 12) and 0x0F
        val all = intArrayOf(c, d, e, f, g)
        val args = all.copyOfRange(0, a.coerceIn(0, 5))
        return DexInsn.Invoke(refAt(refs, methodIdx), args, opcode == OP_INVOKE_STATIC)
    }

    /** invoke-kind/range {vCCCC .. vNNNN}, meth@BBBB — a contiguous register run. */
    private fun decodeInvoke3rc(bytes: ByteArray, base: Int, opcode: Int, refs: List<String?>): DexInsn? {
        val count = bytes[base + 1].toInt() and 0xFF
        val methodIdx = readU2(bytes, base + 2)
        val first = readU2(bytes, base + 4)
        if (methodIdx < 0 || first < 0) return null
        val args = IntArray(count.coerceAtMost(256)) { first + it }
        return DexInsn.Invoke(refAt(refs, methodIdx), args, opcode == OP_INVOKE_STATIC_RANGE)
    }

    private fun readMethodRefs(
        bytes: ByteArray,
        types: List<String?>,
        strings: List<String?>
    ): List<String?>? {
        val count = readU4(bytes, METHOD_IDS_SIZE)
        val off = readU4(bytes, METHOD_IDS_OFF)
        if (count <= 0 || count > MAX_METHODS) return null
        if (off < HEADER_MIN || off + count.toLong() * METHOD_ID_SIZE > bytes.size) return null

        return List(count) { i ->
            val p = off + i * METHOD_ID_SIZE
            val owner = types.getOrNull(readU2(bytes, p))
            val name = strings.getOrNull(readU4(bytes, p + 4))
            if (owner != null && name != null) "$owner->$name" else null
        }
    }

    private fun readTypes(bytes: ByteArray, strings: List<String?>): List<String?>? {
        val count = readU4(bytes, TYPE_IDS_SIZE)
        val off = readU4(bytes, TYPE_IDS_OFF)
        if (count <= 0 || count > MAX_TYPES) return null
        if (off < HEADER_MIN || off + count.toLong() * 4 > bytes.size) return null
        return List(count) { i -> strings.getOrNull(readU4(bytes, off + i * 4)) }
    }

    /** Size in code units of a payload table, or 0 if [ident] is not one. */
    private fun payloadSize(bytes: ByteArray, base: Int, ident: Int): Int = when (ident) {
        0x0100 -> { // packed-switch-payload: u2 size, then size*2 units of targets
            val size = readU2(bytes, base + 2)
            if (size < 0) 1 else size * 2 + 4
        }
        0x0200 -> { // sparse-switch-payload: u2 size, then size keys + size targets
            val size = readU2(bytes, base + 2)
            if (size < 0) 1 else size * 4 + 2
        }
        0x0300 -> { // fill-array-data-payload: u2 width, u4 size, then the data
            val width = readU2(bytes, base + 2)
            val size = readU4(bytes, base + 4)
            if (width < 0 || size < 0) 1 else ((size.toLong() * width + 1) / 2 + 4).toInt()
        }
        else -> 0
    }

    /** A restartable uleb128 reader that latches a failure rather than throwing. */
    private class Uleb(val bytes: ByteArray, start: Int) {
        var pos = start
        var failed = false

        fun read(): Int {
            if (failed) return -1
            var result = 0
            var shift = 0
            while (shift <= 28) {
                if (pos < 0 || pos >= bytes.size) { failed = true; return -1 }
                val b = bytes[pos++].toInt()
                result = result or ((b and 0x7F) shl shift)
                if (b and 0x80 == 0) return result
                shift += 7
            }
            failed = true
            return -1
        }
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
