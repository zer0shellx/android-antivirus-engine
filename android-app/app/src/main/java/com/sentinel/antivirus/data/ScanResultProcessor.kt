package com.sentinel.antivirus.data

import android.content.Context
import com.sentinel.antivirus.core.Prefs
import com.sentinel.antivirus.data.deep.ScanOutcome
import com.sentinel.antivirus.data.deep.Verdict
import com.sentinel.antivirus.service.ThreatNotifier

data class ScanDisposition(
    val actionable: Boolean,
    val notify: Boolean,
    val report: Boolean,
    val danger: Boolean,
    val severity: String
)

/** Pure policy kept separate so notification/reporting thresholds are testable. */
object ScanResultPolicy {
    fun forVerdict(verdict: Verdict): ScanDisposition = when (verdict) {
        Verdict.UNKNOWN -> ScanDisposition(false, false, false, true, "unknown")
        Verdict.CLEAN -> ScanDisposition(false, false, false, false, "clean")
        Verdict.SUSPICIOUS -> ScanDisposition(true, true, true, true, "medium")
        Verdict.HIGH_RISK -> ScanDisposition(true, true, true, true, "high")
        Verdict.MALICIOUS -> ScanDisposition(true, true, true, true, "critical")
    }
}

/** Applies, persists, reports, and optionally notifies one unified scan result. */
object ScanResultProcessor {
    fun process(
        ctx: Context,
        app: AppInfo,
        outcome: ScanOutcome,
        trigger: ScanTrigger,
        notifyUser: Boolean
    ) {
        outcome.applyTo(app)
        val isNew = ScanHistory.record(ctx, app, outcome, trigger)
        val policy = ScanResultPolicy.forVerdict(outcome.verdict.verdict)
        val ignored = Prefs.isIgnored(app.id)

        if (isNew && policy.report && !ignored) {
            Backend.reportAnalysis(app, outcome, policy.severity)
        }
        if (isNew && notifyUser && policy.notify && !ignored) {
            ThreatNotifier.notifyAnalysis(ctx, app.name, outcome.verdict)
        }

        if (trigger != ScanTrigger.FULL_DEVICE) {
            ProtectionLog.record(
                ProtectionEvent(
                    title = eventTitle(app.name, outcome.verdict.verdict),
                    detail = eventDetail(outcome),
                    danger = policy.danger,
                    at = System.currentTimeMillis()
                ),
                threat = outcome.verdict.isThreat
            )
        }
    }

    private fun eventTitle(appName: String, verdict: Verdict): String = when (verdict) {
        Verdict.UNKNOWN -> "Scan failed: $appName"
        Verdict.CLEAN -> "Analyzed: $appName"
        Verdict.SUSPICIOUS -> "Suspicious app: $appName"
        Verdict.HIGH_RISK -> "High-risk app: $appName"
        Verdict.MALICIOUS -> "Threat detected: $appName"
    }

    private fun eventDetail(outcome: ScanOutcome): String {
        val depth = outcome.depth.name.lowercase().replaceFirstChar { it.uppercase() }
        val reason = outcome.verdict.reasons.firstOrNull() ?: "No details available"
        return "$depth scan - score ${outcome.verdict.score}/100 - $reason"
    }
}
