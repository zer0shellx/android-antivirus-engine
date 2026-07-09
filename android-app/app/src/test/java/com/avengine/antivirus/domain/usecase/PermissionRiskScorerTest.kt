package com.avengine.antivirus.domain.usecase

import com.avengine.antivirus.domain.model.ApkMetadata
import com.avengine.antivirus.domain.model.RiskLevel
import org.junit.Assert.assertEquals
import org.junit.Test

class PermissionRiskScorerTest {

    private val scorer = PermissionRiskScorer()

    @Test
    fun smsBootAndOverlayScoresSuspiciousAndCountsSmsOnce() {
        val verdict = scorer.score(
            metadata(
                permissions = listOf(
                    "android.permission.READ_SMS",
                    "android.permission.SEND_SMS",
                    "android.permission.RECEIVE_BOOT_COMPLETED",
                    "android.permission.SYSTEM_ALERT_WINDOW",
                )
            )
        )

        assertEquals(70, verdict.riskScore)
        assertEquals(RiskLevel.SUSPICIOUS, verdict.level)
        assertEquals(
            listOf(
                "Uses SMS permissions",
                "Starts on boot",
                "Uses overlay permission",
            ),
            verdict.reasons,
        )
    }

    @Test
    fun internetOnlyScoresClean() {
        val verdict = scorer.score(
            metadata(permissions = listOf("android.permission.INTERNET"))
        )

        assertEquals(0, verdict.riskScore)
        assertEquals(RiskLevel.CLEAN, verdict.level)
        assertEquals(emptyList<String>(), verdict.reasons)
    }

    @Test
    fun accessibilityBootAndOverlayScoresHighRisk() {
        val verdict = scorer.score(
            metadata(
                permissions = listOf(
                    "android.permission.BIND_ACCESSIBILITY_SERVICE",
                    "android.permission.RECEIVE_BOOT_COMPLETED",
                    "android.permission.SYSTEM_ALERT_WINDOW",
                )
            )
        )

        assertEquals(80, verdict.riskScore)
        assertEquals(RiskLevel.HIGH_RISK, verdict.level)
    }

    private fun metadata(permissions: List<String>): ApkMetadata =
        ApkMetadata(
            packageName = "com.example.test",
            versionName = "1.0",
            versionCode = 1,
            targetSdkVersion = 34,
            permissions = permissions,
            exportedComponents = emptyList(),
        )
}
