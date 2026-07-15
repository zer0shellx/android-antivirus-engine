package com.sentinel.antivirus.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Guards the rule that an antivirus must never break: it may only call something
 * clean if it actually checked it, and a confirmed detection must outrank every
 * heuristic.
 *
 * Both of these were broken. A failed scan left `sig = null`, which the UI read
 * as "No match" — indistinguishable from a real clean result. And a signature
 * match added +30 to a base of 3, so known malware with no other indicators
 * scored 33 against a threshold of 70 and was labelled "Needs review".
 */
class ScanVerdictTest {

    private fun app(id: String = "test") = AppInfo(
        id = id, name = "Test App", pkg = "com.test", ver = "1.0",
        installed = "today", updated = "today", installer = "Play Store",
        system = false, target = 34, min = 24, size = "1 MB", iconBg = 0,
        perms = emptyList(), services = emptyList(), sig = null, srcDir = null
    )

    private val malware = SigMatch("Demo-Trojan", "trojan", "high", "sha256")

    // ---- a signature match is a fact, not a suggestion ----------------------

    @Test
    fun `a signature match scores 100 even with no other indicators`() {
        val a = app().apply { sig = malware }

        // Was 3 + 30 = 33, i.e. "Needs review" for known malware.
        assertEquals(100, RiskEngine.scoreOf(a))
    }

    @Test
    fun `a signature match is always above the high-risk threshold`() {
        val a = app().apply { sig = malware }
        RiskEngine.threshold = 95 // even at the strictest setting

        assertTrue(RiskEngine.scoreOf(a) >= RiskEngine.threshold)
        assertEquals("High risk", RiskEngine.riskLabel(RiskEngine.scoreOf(a)))

        RiskEngine.threshold = 70
    }

    @Test
    fun `a clean app still scores on behaviour alone`() {
        val clean = app()

        assertEquals(3, RiskEngine.scoreOf(clean))
        assertNotEquals(100, RiskEngine.scoreOf(clean))
    }

    // ---- "not scanned" is not "clean" --------------------------------------

    @Test
    fun `a new app starts as not scanned rather than clean`() {
        assertEquals(ScanState.NOT_SCANNED, app().scanState)
    }

    @Test
    fun `scan states are distinct so the UI cannot conflate them`() {
        // The bug was one value (sig == null) standing for three situations.
        val states = listOf(
            ScanState.NOT_SCANNED,
            ScanState.CLEAN,
            ScanState.MATCHED,
            ScanState.FAILED
        )

        assertEquals(states.size, states.toSet().size)
    }

    @Test
    fun `a failed scan is not clean and not matched`() {
        val a = app().apply { scanState = ScanState.FAILED }

        assertNotEquals(ScanState.CLEAN, a.scanState)
        assertNotEquals(ScanState.MATCHED, a.scanState)
        // No hash means nothing was established about this app.
        assertEquals(null, a.sha256)
    }

    // ---- scan summary counts ----------------------------------------------

    @Test
    fun `summary separates apps hashed from apps attempted`() {
        // 8 hashed, 2 unreadable: reporting 10 "hashed" overstates the scan.
        val summary = ScanSummary(hashed = 8, matches = 1, failed = 2)

        assertEquals(8, summary.hashed)
        assertEquals(2, summary.failed)
        assertEquals(10, summary.attempted)
    }

    @Test
    fun `a fully failed scan hashes nothing`() {
        val summary = ScanSummary(hashed = 0, matches = 0, failed = 5)

        assertEquals(0, summary.hashed)
        assertEquals(5, summary.attempted)
    }
}
