package com.sentinel.antivirus.data.deep

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import java.io.ByteArrayOutputStream
import org.junit.Test

/**
 * Proves the byte-level bytecode decoder on a real, assembled DEX.
 *
 * [TaintAnalyzerTest] tests the taint model on synthetic instructions; this
 * tests the other half — that [DexCode] reads a genuine DEX down to its method
 * bodies and decodes the instruction stream correctly. The two together cover
 * the path an actual APK takes, without either half masking a bug in the other.
 *
 * The DEX here is hand-assembled: header, string/type/method tables, one class
 * with one method, and a real code_item. Assembling it rather than mocking is
 * the whole point — the width table and the invoke decoding only matter on true
 * bytes, and a stubbed reader would pass while the real one desynced.
 */
class TaintDexIntegrationTest {

    /**
     * Assembles a single-method DEX.
     *
     * @param types  type descriptors; index is the type id
     * @param methods (classTypeIndex, methodName) pairs; index is the method id
     * @param definingMethod  which method id is the one with a body
     * @param registers  register count the code_item declares
     * @param code  the instruction stream, as 16-bit code units
     */
    private fun assembleDex(
        types: List<String>,
        methods: List<Pair<Int, String>>,
        definingMethod: Int,
        registers: Int,
        code: IntArray
    ): ByteArray {
        // Intern every string the tables reference: type descriptors and method
        // names. Order fixes the index.
        val stringList = ArrayList<String>()
        val stringIdx = HashMap<String, Int>()
        fun intern(s: String): Int = stringIdx.getOrPut(s) { stringList.add(s); stringList.size - 1 }
        types.forEach { intern(it) }
        methods.forEach { intern(it.second) }

        val header = ByteArray(112)
        val body = ByteArrayOutputStream()
        var cursor = 112
        fun align4() { while ((112 + body.size()) % 4 != 0) body.write(0) }

        // --- string data items, recording each item's absolute offset ---
        val stringDataOff = IntArray(stringList.size)
        stringList.forEachIndexed { i, s ->
            stringDataOff[i] = 112 + body.size()
            writeUleb(body, s.length)          // utf16 length; ASCII so = length
            body.write(s.toByteArray(Charsets.UTF_8))
            body.write(0)
        }

        align4()
        val stringIdsOff = 112 + body.size()
        stringDataOff.forEach { u4(body, it) }

        align4()
        val typeIdsOff = 112 + body.size()
        types.forEach { u4(body, intern(it)) } // each type_id -> string index of descriptor

        align4()
        val methodIdsOff = 112 + body.size()
        methods.forEach { (classType, name) ->
            u2(body, classType)   // class_idx -> type id
            u2(body, 0)           // proto_idx (unused by the parser)
            u4(body, intern(name)) // name_idx -> string id
        }

        // --- code_item (must be reachable from class_data) ---
        align4()
        val codeOff = 112 + body.size()
        u2(body, registers)     // registers_size
        u2(body, 0)             // ins_size
        u2(body, 2)             // outs_size
        u2(body, 0)             // tries_size
        u4(body, 0)             // debug_info_off
        u4(body, code.size)     // insns_size, in code units
        code.forEach { u2(body, it) }

        // --- class_data_item ---
        align4()
        val classDataOff = 112 + body.size()
        writeUleb(body, 0)              // static_fields_size
        writeUleb(body, 0)              // instance_fields_size
        writeUleb(body, 1)              // direct_methods_size
        writeUleb(body, 0)              // virtual_methods_size
        writeUleb(body, definingMethod) // method_idx_diff (first, so absolute)
        writeUleb(body, 9)              // access_flags: public static
        writeUleb(body, codeOff)        // code_off

        // --- class_defs (one class, defining type 0) ---
        align4()
        val classDefsOff = 112 + body.size()
        val classDef = ByteArray(32)
        writeU4(classDef, 0, 0)             // class_idx -> type 0
        writeU4(classDef, 24, classDataOff) // class_data_off
        body.write(classDef)

        // --- header fields the parsers read ---
        byteArrayOf(0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0x00).copyInto(header)
        writeU4(header, 56, stringList.size); writeU4(header, 60, stringIdsOff)
        writeU4(header, 64, types.size); writeU4(header, 68, typeIdsOff)
        writeU4(header, 88, methods.size); writeU4(header, 92, methodIdsOff)
        writeU4(header, 96, 1); writeU4(header, 100, classDefsOff)

        return header + body.toByteArray()
    }

    // Little-endian writers.
    private fun u2(o: ByteArrayOutputStream, v: Int) { o.write(v and 0xFF); o.write((v shr 8) and 0xFF) }
    private fun u4(o: ByteArrayOutputStream, v: Int) {
        o.write(v and 0xFF); o.write((v shr 8) and 0xFF)
        o.write((v shr 16) and 0xFF); o.write((v shr 24) and 0xFF)
    }
    private fun writeU4(b: ByteArray, off: Int, v: Int) {
        b[off] = (v and 0xFF).toByte(); b[off + 1] = ((v shr 8) and 0xFF).toByte()
        b[off + 2] = ((v shr 16) and 0xFF).toByte(); b[off + 3] = ((v shr 24) and 0xFF).toByte()
    }
    private fun writeUleb(o: ByteArrayOutputStream, value: Int) {
        var v = value
        while (true) {
            val b = v and 0x7F
            v = v ushr 7
            if (v == 0) { o.write(b); break } else o.write(b or 0x80)
        }
    }

    /**
     * Body of `beacon()`:
     *   invoke-virtual {v1}, meth@0        (getImei)
     *   move-result-object v0
     *   invoke-virtual {v2, v0}, meth@1    (new URL(imei))
     *   return-void
     */
    private val flowCode = intArrayOf(
        0x106E, 0x0000, 0x0001, // invoke-virtual {v1}, meth@0
        0x000C,                 // move-result-object v0
        0x206E, 0x0001, 0x0002, // invoke-virtual {v2,v0}, meth@1
        0x0E00                  // return-void
    )

    private fun flowDex() = assembleDex(
        types = listOf(
            "Lapp/A;",
            "Landroid/telephony/TelephonyManager;",
            "Ljava/net/URL;"
        ),
        methods = listOf(
            1 to "getImei",   // meth@0: TelephonyManager.getImei
            2 to "<init>",    // meth@1: URL.<init>
            0 to "beacon"     // meth@2: the body
        ),
        definingMethod = 2,
        registers = 4,
        code = flowCode
    )

    // ---- the decoder ------------------------------------------------------

    @Test
    fun `the assembled dex decodes into the expected instructions`() {
        val methods = DexCode.methods(flowDex())

        assertEquals(1, methods.size)
        val body = methods[0]
        assertEquals("Lapp/A;->beacon", body.ref)

        val invokes = body.instructions.filterIsInstance<DexInsn.Invoke>()
        assertEquals(2, invokes.size)
        assertTrue(invokes[0].methodRef!!.contains("getImei"))
        assertTrue(invokes[1].methodRef!!.contains("Ljava/net/URL;-><init>"))
        // The register operands must survive decoding, or taint tracks nothing.
        assertEquals(listOf(1), invokes[0].args.toList())
        assertEquals(listOf(2, 0), invokes[1].args.toList())

        assertTrue(body.instructions.any { it is DexInsn.MoveResult && it.dest == 0 })
    }

    // ---- end to end -------------------------------------------------------

    @Test
    fun `a real dex with a device-id-to-network flow is detected`() {
        val evidence = TaintAnalyzer.analyze(flowDex())

        assertTrue("the walk did not complete", evidence.complete)
        assertTrue(
            "flow not found: ${evidence.flows}",
            evidence.hasFlow("device-id", "network")
        )
    }

    @Test
    fun `a real dex that only reads the identifier yields no flow`() {
        // Same as flowDex but the body just reads the IMEI and returns it.
        val readOnly = intArrayOf(
            0x106E, 0x0000, 0x0001, // invoke-virtual {v1}, meth@0 (getImei)
            0x000C,                 // move-result-object v0
            0x0E00                  // return-void
        )
        val dex = assembleDex(
            types = listOf("Lapp/A;", "Landroid/telephony/TelephonyManager;"),
            methods = listOf(1 to "getImei", 0 to "read"),
            definingMethod = 1,
            registers = 2,
            code = readOnly
        )

        val evidence = TaintAnalyzer.analyze(dex)

        assertTrue("the walk did not complete", evidence.complete)
        assertTrue("reading alone must not be a flow", evidence.flows.isEmpty())
    }
}
