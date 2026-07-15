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

    fun scoreOf(a: AppInfo): Int {
        var s = 3
        WEIGHTS.forEach { if (it.test(a)) s += it.pts }
        return minOf(100, s)
    }

    /** All apps with scores populated, highest risk first. */
    fun computed(): List<AppInfo> =
        SampleData.apps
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

    /** Deterministic pseudo SHA-256-looking hash, matching the reference. */
    fun hashFor(id: String): String {
        var h = 7L
        for (c in id) h = (h * 33 + c.code) and 0xFFFFFFFFL
        var x = h and 0xFFFFFFFFL
        val hx = "0123456789abcdef"
        val sb = StringBuilder(64)
        repeat(64) {
            x = (x * 1103515245L + 12345L) and 0xFFFFFFFFL
            sb.append(hx[(x and 15L).toInt()])
        }
        return sb.toString()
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

    fun healthScore(list: List<AppInfo>): Int {
        val avg = Math.round(list.sumOf { it.score }.toDouble() / list.size).toInt()
        return maxOf(0, 100 - avg - highRisk(list).size * 4)
    }

    /** Permission -> app count, ordered by count desc (ties keep PERM_ORDER). */
    fun permCounts(list: List<AppInfo>): List<Pair<String, Int>> =
        SampleData.PERM_ORDER
            .map { p -> p to list.count { it.perms.contains(p) } }
            .filter { it.second > 0 }
            .sortedByDescending { it.second }
}
