package com.sentinel.antivirus.data.deep

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Covers structural DEX analysis: resolving the method reference table into the
 * API calls an app actually links against.
 *
 * The distinction being tested is the whole point of the class. A string search
 * finds `sendTextMessage` in a log line; the method table only contains it when
 * the code genuinely calls it.
 */
class DexAnalyzerTest {

    /**
     * Builds a structurally valid DEX with real string, type, method and class
     * tables — enough for the analyzer to resolve references the same way it
     * would on a real APK.
     */
    private fun buildDex(
        strings: List<String>,
        typeIndices: List<Int>,
        methods: List<Triple<Int, Int, Int>>,
        definedTypeIndices: List<Int> = emptyList()
    ): ByteArray {
        val headerSize = 112
        val stringIdsOff = headerSize
        val typeIdsOff = stringIdsOff + strings.size * 4
        val methodIdsOff = typeIdsOff + typeIndices.size * 4
        val classDefsOff = methodIdsOff + methods.size * 8
        val dataOff = classDefsOff + definedTypeIndices.size * 32

        val data = mutableListOf<Byte>()
        val stringOffsets = mutableListOf<Int>()
        strings.forEach { s ->
            stringOffsets.add(dataOff + data.size)
            data.add(s.length.toByte()) // uleb128, single byte for < 128
            data.addAll(s.toByteArray(Charsets.UTF_8).toList())
            data.add(0)
        }

        val out = ByteArray(dataOff + data.size)
        byteArrayOf(0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0x00).copyInto(out) // "dex\n035\0"

        writeU4(out, 0x38, strings.size); writeU4(out, 0x3C, stringIdsOff)
        writeU4(out, 0x40, typeIndices.size); writeU4(out, 0x44, typeIdsOff)
        writeU4(out, 0x58, methods.size); writeU4(out, 0x5C, methodIdsOff)
        writeU4(out, 0x60, definedTypeIndices.size); writeU4(out, 0x64, classDefsOff)

        stringOffsets.forEachIndexed { i, off -> writeU4(out, stringIdsOff + i * 4, off) }
        typeIndices.forEachIndexed { i, si -> writeU4(out, typeIdsOff + i * 4, si) }
        methods.forEachIndexed { i, (classIdx, protoIdx, nameIdx) ->
            val p = methodIdsOff + i * 8
            writeU2(out, p, classIdx)
            writeU2(out, p + 2, protoIdx)
            writeU4(out, p + 4, nameIdx)
        }
        definedTypeIndices.forEachIndexed { i, ti -> writeU4(out, classDefsOff + i * 32, ti) }

        data.forEachIndexed { i, b -> out[dataOff + i] = b }
        return out
    }

    private fun writeU4(b: ByteArray, off: Int, v: Int) {
        b[off] = (v and 0xFF).toByte()
        b[off + 1] = ((v shr 8) and 0xFF).toByte()
        b[off + 2] = ((v shr 16) and 0xFF).toByte()
        b[off + 3] = ((v shr 24) and 0xFF).toByte()
    }

    private fun writeU2(b: ByteArray, off: Int, v: Int) {
        b[off] = (v and 0xFF).toByte()
        b[off + 1] = ((v shr 8) and 0xFF).toByte()
    }

    /** strings: 0 SmsManager desc, 1 method name, 2 app class desc, 3 app method */
    private fun smsDex() = buildDex(
        strings = listOf(
            "Landroid/telephony/SmsManager;",
            "sendTextMessage",
            "Lcom/evil/app/Main;",
            "onCreate"
        ),
        typeIndices = listOf(0, 2),                       // type 0 -> SmsManager, type 1 -> app class
        methods = listOf(Triple(0, 0, 1), Triple(1, 0, 3)),
        definedTypeIndices = listOf(1)                    // the app defines only its own class
    )

    @Test
    fun `resolves a framework API call from the method table`() {
        val result = DexAnalyzer.analyze(smsDex())

        assertTrue(result.complete)
        assertTrue(result.apiCalls.contains("Landroid/telephony/SmsManager;->sendTextMessage"))
    }

    @Test
    fun `excludes methods the app defines itself`() {
        // The app's own onCreate is its code, not an Android capability it
        // reached for. Including it would make every app look like it "calls" a
        // hundred suspicious-sounding things.
        val result = DexAnalyzer.analyze(smsDex())

        assertFalse(result.apiCalls.any { it.contains("Lcom/evil/app/Main;") })
        assertTrue(result.definedClasses.contains("Lcom/evil/app/Main;"))
    }

    @Test
    fun `callsApi matches on a substring, case-insensitively`() {
        val result = DexAnalyzer.analyze(smsDex())

        assertTrue(result.callsApi("sendTextMessage"))
        assertTrue(result.callsApi("SENDTEXTMESSAGE"))
        assertTrue(result.callsApi("SmsManager"))
        assertFalse(result.callsApi("getDeviceId"))
    }

    @Test
    fun `counts references and defined classes`() {
        val result = DexAnalyzer.analyze(smsDex())

        assertEquals(2, result.methodRefCount)
        assertEquals(1, result.definedClassCount)
        assertEquals(2, result.referencedClasses.size)
    }

    @Test
    fun `rejects anything that is not a dex`() {
        assertFalse(DexAnalyzer.analyze("not a dex".toByteArray()).complete)
        assertFalse(DexAnalyzer.analyze(ByteArray(0)).complete)
        assertFalse(DexAnalyzer.analyze(ByteArray(200)).complete)
    }

    @Test
    fun `a truncated dex fails closed rather than crashing`() {
        val dex = smsDex()

        assertFalse(DexAnalyzer.analyze(dex.copyOf(80)).complete)
        assertFalse(DexAnalyzer.analyze(dex.copyOf(dex.size / 2)).complete)
    }

    @Test
    fun `a crafted method count cannot force a huge allocation`() {
        // This parses attacker-controlled bytes: a claimed 2 billion methods
        // must be refused, not allocated.
        val dex = smsDex()
        writeU4(dex, 0x58, Int.MAX_VALUE)

        assertFalse(DexAnalyzer.analyze(dex).complete)
    }

    @Test
    fun `an out-of-bounds table offset is refused`() {
        val dex = smsDex()
        writeU4(dex, 0x5C, 999_999)

        assertFalse(DexAnalyzer.analyze(dex).complete)
    }

    @Test
    fun `string table is exposed by index, not deduplicated`() {
        // Resolving a reference needs position to be preserved -- index 3 must
        // stay index 3 even if index 1 holds the same text.
        val dex = buildDex(
            strings = listOf("alpha", "beta", "alpha", "delta"),
            typeIndices = listOf(0),
            methods = emptyList()
        )

        val table = DexStrings.stringTable(dex)

        assertEquals(4, table.size)
        assertEquals("alpha", table[0])
        assertEquals("alpha", table[2])
        assertEquals("delta", table[3])
    }
}
