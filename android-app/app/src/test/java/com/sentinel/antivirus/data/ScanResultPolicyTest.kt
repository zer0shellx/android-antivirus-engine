package com.sentinel.antivirus.data

import com.sentinel.antivirus.data.deep.ScanDepth
import com.sentinel.antivirus.data.deep.ScanOutcome
import com.sentinel.antivirus.data.deep.ScanVerdict
import com.sentinel.antivirus.data.deep.Verdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanResultPolicyTest {
    private fun app() = AppInfo(
        id = "example.app",
        name = "Example",
        pkg = "example.app",
        ver = "1",
        installed = "today",
        updated = "today",
        installer = "Play Store",
        system = false,
        target = 34,
        min = 28,
        size = "1 MB",
        iconBg = 0,
        perms = emptyList(),
        services = emptyList(),
        sig = null,
        srcDir = "/tmp/example.apk"
    )

    @Test
    fun `only actionable verdicts notify and report`() {
        assertFalse(ScanResultPolicy.forVerdict(Verdict.UNKNOWN).report)
        assertFalse(ScanResultPolicy.forVerdict(Verdict.CLEAN).notify)
        assertTrue(ScanResultPolicy.forVerdict(Verdict.SUSPICIOUS).notify)
        assertTrue(ScanResultPolicy.forVerdict(Verdict.HIGH_RISK).report)
        assertTrue(ScanResultPolicy.forVerdict(Verdict.MALICIOUS).report)
    }

    @Test
    fun `heuristic outcome updates app without inventing a signature match`() {
        val app = app()
        val verdict = ScanVerdict(Verdict.HIGH_RISK, 82, listOf("Combined risky behavior"))
        val outcome = ScanOutcome(verdict, ScanDepth.DEEP, "b".repeat(32), "a".repeat(64), 25)

        outcome.applyTo(app)

        assertEquals(ScanState.CLEAN, app.scanState)
        assertNull(app.sig)
        assertEquals(Verdict.HIGH_RISK, app.analysisVerdict?.verdict)
        assertEquals(ScanDepth.DEEP, app.scanDepth)
        assertEquals("a".repeat(64), app.sha256)
    }

    @Test
    fun `unknown outcome clears stale clean state`() {
        val app = app().apply { scanState = ScanState.CLEAN }
        val verdict = ScanVerdict(Verdict.UNKNOWN, 0, listOf("Scan failed"))

        ScanOutcome(verdict, ScanDepth.FAST, null, null, 3).applyTo(app)

        assertEquals(ScanState.FAILED, app.scanState)
        assertEquals(Verdict.UNKNOWN, app.analysisVerdict?.verdict)
    }
}
