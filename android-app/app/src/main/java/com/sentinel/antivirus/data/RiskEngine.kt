package com.sentinel.antivirus.data

import com.sentinel.antivirus.data.SampleData.DANGEROUS
import com.sentinel.antivirus.data.SampleData.SPECIAL
import com.sentinel.antivirus.data.SampleData.WEIGHTS

/**
 * The behavior-based scoring engine. Each weighted indicator that matches an
 * app adds its points on top of a base score of 3, capped at 100.
 */
object RiskEngine {

    const val CY = 0xFF22D3EE.toInt()
    const val GR = 0xFF34D399.toInt()
    const val AM = 0xFFFBBF24.toInt()
    const val RD = 0xFFF87171.toInt()

    var threshold: Int = 70

    /**
     * Weighted behaviour score, 3..100.
     *
     * A signature match short-circuits to 100 rather than adding points. The
     * weights are heuristics about how an app *might* behave; a hash match is a
     * fact about what it *is*. Summed as a mere +30, known malware with no other
     * indicators scored 33 and was labelled "Needs review" — a confirmed
     * detection has to outrank every heuristic, not compete with them.
     */
    fun scoreOf(a: AppInfo): Int {
        if (a.sig != null) return 100
        var s = 3
        WEIGHTS.forEach { if (it.test(a)) s += it.pts }
        return minOf(100, s)
    }

    /** All apps with scores populated, highest risk first. */
    fun computed(): List<AppInfo> =
        AppCatalog.apps
            .onEach { it.score = scoreOf(it) }
            .sortedByDescending { it.score }

    fun riskColor(score: Int): Int = when {
        score >= threshold -> RD
        score >= 30 -> AM
        else -> GR
    }

    fun riskLabel(score: Int): String = when {
        score >= threshold -> "High risk"
        score >= 30 -> "Needs review"
        else -> "Low risk"
    }

    fun permColor(p: String): Int = when {
        DANGEROUS.contains(p) -> RD
        SPECIAL.contains(p) -> AM
        else -> GR
    }

    fun permLevel(p: String): String = when {
        DANGEROUS.contains(p) -> "dangerous"
        SPECIAL.contains(p) -> "special"
        else -> "normal"
    }

    // ---- aggregate analyzers ----------------------------------------------

    fun highRisk(list: List<AppInfo>) = list.filter { it.score >= threshold }
    fun accessibilityApps(list: List<AppInfo>) = list.filter { it.perms.contains("Accessibility") }
    fun foregroundApps(list: List<AppInfo>) = list.filter { it.services.isNotEmpty() }

    /** Apps whose file hash matched a local signature definition. */
    fun matchedApps(list: List<AppInfo>) = list.filter { it.sig != null }

    /** Color for a signature severity string (info/low/medium/high/critical). */
    fun severityColor(severity: String): Int = when (severity.lowercase()) {
        "high", "critical" -> RD
        "medium", "low" -> AM
        else -> GR
    }

    /**
     * Device health, 0..100, driven by the riskiest apps rather than an average
     * over everything. Averaging let dozens of benign system apps dilute a few
     * dangerous ones, so the score sat near the same value whatever the user
     * installed. Now each high-risk app costs 16 and each "needs review" app 5,
     * so installing a risky APK visibly pulls health down.
     */
    fun healthScore(list: List<AppInfo>): Int {
        if (list.isEmpty()) return 100
        val high = list.count { it.score >= threshold }
        val review = list.count { it.score in 30 until threshold }
        return (100 - high * 16 - review * 5).coerceIn(0, 100)
    }

    /** Permission -> app count, ordered by count desc (ties keep PERM_ORDER). */
    fun permCounts(list: List<AppInfo>): List<Pair<String, Int>> =
        SampleData.PERM_ORDER
            .map { p -> p to list.count { it.perms.contains(p) } }
            .filter { it.second > 0 }
            .sortedByDescending { it.second }
}
