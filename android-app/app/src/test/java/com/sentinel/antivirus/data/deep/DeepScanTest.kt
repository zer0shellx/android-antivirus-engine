package com.sentinel.antivirus.data.deep

import com.sentinel.antivirus.data.SigMatch
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Covers the deep-scan engine end to end: the DEX parser on real bytes, the rule
 * engine's combination logic, and the verdict fusion.
 *
 * All pure JVM — no emulator — because detection logic is the part that must be
 * provable, not merely plausible.
 */
class DeepScanTest {

    // ---- DEX parsing -------------------------------------------------------

    /** A minimal but structurally valid DEX carrying [strings] in its table. */
    private fun buildDex(strings: List<String>): ByteArray {
        val headerSize = 112
        val idTableOff = headerSize
        val dataOff = idTableOff + strings.size * 4

        val data = mutableListOf<Byte>()
        val offsets = mutableListOf<Int>()
        strings.forEach { s ->
            offsets.add(dataOff + data.size)
            data.add(s.length.toByte()) // uleb128, single byte for < 128
            data.addAll(s.toByteArray(Charsets.UTF_8).toList())
            data.add(0)
        }

        val out = ByteArray(dataOff + data.size)
        // magic "dex\n035\0"
        byteArrayOf(0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0x00).copyInto(out)
        writeU4(out, 56, strings.size)
        writeU4(out, 60, idTableOff)
        offsets.forEachIndexed { i, off -> writeU4(out, idTableOff + i * 4, off) }
        data.forEachIndexed { i, b -> out[dataOff + i] = b }
        return out
    }

    private fun writeU4(b: ByteArray, off: Int, v: Int) {
        b[off] = (v and 0xFF).toByte()
        b[off + 1] = ((v shr 8) and 0xFF).toByte()
        b[off + 2] = ((v shr 16) and 0xFF).toByte()
        b[off + 3] = ((v shr 24) and 0xFF).toByte()
    }

    @Test
    fun `extracts strings from a valid dex`() {
        val dex = buildDex(listOf("Landroid/telephony/SmsManager;", "sendTextMessage", "http://evil.example"))

        val found = DexStrings.extract(dex)

        assertTrue(found.contains("sendTextMessage"))
        assertTrue(found.contains("http://evil.example"))
        assertEquals(3, found.size)
    }

    @Test
    fun `rejects anything that is not a dex`() {
        assertFalse(DexStrings.isDex(ByteArray(200)))
        assertTrue(DexStrings.extract("not a dex file at all".toByteArray()).isEmpty())
        assertTrue(DexStrings.extract(ByteArray(0)).isEmpty())
    }

    @Test
    fun `a truncated dex yields nothing rather than crashing`() {
        // Hostile input must fail closed: this parses attacker-controlled bytes.
        val dex = buildDex(listOf("hello"))

        assertTrue(DexStrings.extract(dex.copyOf(60)).isEmpty())
    }

    @Test
    fun `a crafted string count cannot force a huge allocation`() {
        val dex = buildDex(listOf("hello"))
        writeU4(dex, 56, Int.MAX_VALUE) // claim 2 billion strings

        assertTrue(DexStrings.extract(dex).isEmpty())
    }

    @Test
    fun `an out-of-bounds table offset is refused`() {
        val dex = buildDex(listOf("hello"))
        writeU4(dex, 60, 999_999)

        assertTrue(DexStrings.extract(dex).isEmpty())
    }

    // ---- entropy -----------------------------------------------------------

    @Test
    fun `entropy separates uniform bytes from random ones`() {
        val zeros = ByteArray(4096)
        val random = ByteArray(4096).also { java.util.Random(42).nextBytes(it) }

        assertEquals(0.0, ApkInspector.entropyOf(zeros), 0.01)
        // Random data approaches the 8 bits/byte ceiling; packed payloads look like this.
        assertTrue(ApkInspector.entropyOf(random) > 7.5)
        assertEquals(0.0, ApkInspector.entropyOf(ByteArray(0)), 0.001)
    }

    // ---- rule engine -------------------------------------------------------

    private val smsRule = Rule(
        id = "SMS", name = "SMS interception", category = "trojan", severity = "high",
        score = 45, description = "d",
        permissionsAll = listOf("SMS"),
        stringsAny = listOf("sendTextMessage")
    )

    @Test
    fun `a rule needs every one of its conditions`() {
        val permOnly = ScanEvidence(permissions = setOf("SMS"), deepComplete = true)
        val stringOnly = ScanEvidence(strings = setOf("sendTextMessage"), deepComplete = true)
        val both = ScanEvidence(
            permissions = setOf("SMS"),
            strings = setOf("Landroid/telephony/SmsManager;->sendTextMessage"),
            deepComplete = true
        )

        // The permission alone is a messaging app. The API alone is a library.
        assertTrue(RuleEngine.evaluate(permOnly, listOf(smsRule)).isEmpty())
        assertTrue(RuleEngine.evaluate(stringOnly, listOf(smsRule)).isEmpty())
        assertEquals(1, RuleEngine.evaluate(both, listOf(smsRule)).size)
    }

    @Test
    fun `string matching is substring and case-insensitive`() {
        val e = ScanEvidence(
            permissions = setOf("SMS"),
            strings = setOf("Landroid/telephony/SmsManager;->SENDTEXTMESSAGE"),
            deepComplete = true
        )

        assertEquals(1, RuleEngine.evaluate(e, listOf(smsRule)).size)
    }

    @Test
    fun `a string rule cannot fire when the dex was unreadable`() {
        // An app that resists analysis must not score better than one that
        // cooperates: absent evidence is not absent behaviour.
        val e = ScanEvidence(permissions = setOf("SMS"), strings = emptySet(), deepComplete = false)

        assertTrue(RuleEngine.evaluate(e, listOf(smsRule)).isEmpty())
    }

    @Test
    fun `a rule with no conditions never fires`() {
        val empty = Rule(id = "X", name = "x", category = "c", severity = "low", score = 5, description = "d")

        val e = ScanEvidence(permissions = setOf("SMS"), deepComplete = true)

        assertTrue(RuleEngine.evaluate(e, listOf(empty)).isEmpty())
    }

    @Test
    fun `hits are ordered by score`() {
        val low = smsRule.copy(id = "LOW", score = 10)
        val high = smsRule.copy(id = "HIGH", score = 50)
        val e = ScanEvidence(permissions = setOf("SMS"), strings = setOf("sendTextMessage"), deepComplete = true)

        val hits = RuleEngine.evaluate(e, listOf(low, high))

        assertEquals("HIGH", hits.first().rule.id)
    }

    // ---- verdict fusion ----------------------------------------------------

    private val sig = SigMatch("Demo-Trojan", "trojan", "high", "sha256")

    @Test
    fun `a signature match is MALICIOUS regardless of anything else`() {
        val v = VerdictEngine.decide(sig, emptyList(), scanCompleted = true, deepCompleted = false)

        assertEquals(Verdict.MALICIOUS, v.verdict)
        assertEquals(100, v.score)
        assertTrue(v.isThreat)
    }

    @Test
    fun `a failed scan is UNKNOWN, never CLEAN`() {
        val v = VerdictEngine.decide(null, emptyList(), scanCompleted = false, deepCompleted = false)

        assertEquals(Verdict.UNKNOWN, v.verdict)
        assertFalse(v.isThreat)
        assertTrue(v.reasons.first().contains("NOT been checked"))
    }

    @Test
    fun `scores map to the right verdict bands`() {
        fun verdictFor(score: Int): Verdict {
            val r = smsRule.copy(score = score)
            val hit = RuleHit(r, emptyList())
            return VerdictEngine.decide(null, listOf(hit), scanCompleted = true, deepCompleted = true).verdict
        }

        assertEquals(Verdict.CLEAN, verdictFor(10))
        assertEquals(Verdict.SUSPICIOUS, verdictFor(30))
        assertEquals(Verdict.HIGH_RISK, verdictFor(70))
        assertEquals(Verdict.HIGH_RISK, verdictFor(95))
    }

    @Test
    fun `heuristics never reach 100 — that is reserved for a hash match`() {
        val huge = listOf(RuleHit(smsRule.copy(score = 99), emptyList()), RuleHit(smsRule.copy(score = 99), emptyList()))

        val v = VerdictEngine.decide(null, huge, scanCompleted = true, deepCompleted = true)

        assertEquals(99, v.score)
        assertEquals(Verdict.HIGH_RISK, v.verdict)
    }

    @Test
    fun `combined weak indicators escalate the way the design intends`() {
        // No single rule here convicts; together they should.
        val e = ScanEvidence(
            permissions = setOf("SMS", "Accessibility", "Overlay"),
            strings = setOf("sendTextMessage", "performGlobalAction", "DexClassLoader"),
            installerUnknown = true,
            deepComplete = true
        )
        val rules = listOf(
            smsRule,
            Rule("A11Y", "Accessibility abuse", "spyware", "high", 40, "d",
                permissionsAll = listOf("Accessibility"), stringsAny = listOf("performGlobalAction")),
            Rule("LOADER", "Dynamic code", "trojan", "high", 35, "d",
                stringsAny = listOf("DexClassLoader"))
        )

        val v = VerdictEngine.decide(null, RuleEngine.evaluate(e, rules), scanCompleted = true, deepCompleted = true)

        assertEquals(Verdict.HIGH_RISK, v.verdict)
        assertEquals(3, v.hits.size)
        assertTrue(v.reasons.any { it.contains("SMS interception") })
    }

    @Test
    fun `a clean app says the code was not analysed when only the manifest was read`() {
        val v = VerdictEngine.decide(null, emptyList(), scanCompleted = true, deepCompleted = false)

        assertEquals(Verdict.CLEAN, v.verdict)
        // A clean result from a shallow scan is a weaker claim, and says so.
        assertTrue(v.reasons.any { it.contains("not analysed") })
    }
}
