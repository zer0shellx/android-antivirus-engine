package com.avengine.antivirus.domain.usecase

import com.avengine.antivirus.domain.model.ApkMetadata
import com.avengine.antivirus.domain.model.RiskLevel
import com.avengine.antivirus.domain.model.RiskVerdict

class PermissionRiskScorer {

    fun score(metadata: ApkMetadata): RiskVerdict {
        val permissions = metadata.permissions.toSet()
        var score = 0
        val reasons = mutableListOf<String>()

        if (permissions.any { it == READ_SMS || it == SEND_SMS }) {
            score += 25
            reasons += "Uses SMS permissions"
        }

        if (RECEIVE_BOOT_COMPLETED in permissions) {
            score += 25
            reasons += "Starts on boot"
        }

        if (SYSTEM_ALERT_WINDOW in permissions) {
            score += 20
            reasons += "Uses overlay permission"
        }

        if (REQUEST_INSTALL_PACKAGES in permissions) {
            score += 20
            reasons += "Can install other apps"
        }

        if (BIND_ACCESSIBILITY_SERVICE in permissions) {
            score += 35
            reasons += "Uses accessibility service"
        }

        if (READ_CONTACTS in permissions) {
            score += 15
            reasons += "Reads contacts"
        }

        if (READ_CALL_LOG in permissions) {
            score += 20
            reasons += "Reads call logs"
        }

        val cappedScore = score.coerceAtMost(100)
        return RiskVerdict(
            level = classify(cappedScore),
            riskScore = cappedScore,
            reasons = reasons,
        )
    }

    private fun classify(score: Int): RiskLevel =
        when (score) {
            in 0..39 -> RiskLevel.CLEAN
            in 40..79 -> RiskLevel.SUSPICIOUS
            else -> RiskLevel.HIGH_RISK
        }

    companion object {
        private const val READ_SMS = "android.permission.READ_SMS"
        private const val SEND_SMS = "android.permission.SEND_SMS"
        private const val RECEIVE_BOOT_COMPLETED = "android.permission.RECEIVE_BOOT_COMPLETED"
        private const val SYSTEM_ALERT_WINDOW = "android.permission.SYSTEM_ALERT_WINDOW"
        private const val REQUEST_INSTALL_PACKAGES = "android.permission.REQUEST_INSTALL_PACKAGES"
        private const val BIND_ACCESSIBILITY_SERVICE =
            "android.permission.BIND_ACCESSIBILITY_SERVICE"
        private const val READ_CONTACTS = "android.permission.READ_CONTACTS"
        private const val READ_CALL_LOG = "android.permission.READ_CALL_LOG"
    }
}
