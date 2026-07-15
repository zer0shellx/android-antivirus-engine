package com.sentinel.antivirus.data.deep

/**
 * Everything known about one app, from both scan stages, in the shape rules are
 * written against.
 *
 * [deepComplete] matters: absent evidence is not absent behaviour. A rule that
 * needs DEX strings must not quietly pass when the DEX could not be read, or an
 * app that resists analysis would score *better* than one that cooperates.
 */
data class ScanEvidence(
    val permissions: Set<String> = emptySet(),
    val strings: Set<String> = emptySet(),
    val nativeLibCount: Int = 0,
    val maxEntropy: Double = 0.0,
    val installerUnknown: Boolean = false,
    val hasUnprotectedExported: Boolean = false,
    val deepComplete: Boolean = false
)

/**
 * One heuristic, loaded from `assets/heuristics.json` (generated from
 * `signatures/heuristics.yaml`).
 *
 * A rule fires only when **every** condition it declares is satisfied. Combining
 * conditions is the entire point: `SEND_SMS` alone is a messaging app, and
 * accessibility alone is a screen reader. `SEND_SMS` **and** accessibility
 * **and** a reflection loader **and** a hardcoded URL is a banking trojan.
 */
data class Rule(
    val id: String,
    val name: String,
    val category: String,
    val severity: String,
    val score: Int,
    val description: String,
    val permissionsAll: List<String> = emptyList(),
    val permissionsAny: List<String> = emptyList(),
    val stringsAll: List<String> = emptyList(),
    val stringsAny: List<String> = emptyList(),
    val entropyAbove: Double? = null,
    val nativeLibsMin: Int? = null,
    val installerUnknown: Boolean = false,
    val exportedUnprotected: Boolean = false
) {
    /** True when this rule reads DEX strings, and so needs a complete deep scan. */
    val needsDeepScan: Boolean get() = stringsAll.isNotEmpty() || stringsAny.isNotEmpty()
}

/** A rule that fired, and why. The reasons are shown to the user verbatim. */
data class RuleHit(val rule: Rule, val matchedStrings: List<String>)

/**
 * Evaluates heuristic rules against collected evidence.
 *
 * Pure Kotlin with no Android imports, so the whole detection logic is unit
 * testable without an emulator — which for a security control is the difference
 * between "we think it works" and "we know it does".
 */
object RuleEngine {

    /**
     * Rules that fired, highest score first.
     *
     * String matching is case-insensitive and substring-based: a rule looking
     * for `sendTextMessage` should hit `Landroid/telephony/SmsManager;->sendTextMessage`.
     */
    fun evaluate(evidence: ScanEvidence, rules: List<Rule>): List<RuleHit> =
        rules.mapNotNull { rule -> match(rule, evidence) }
            .sortedByDescending { it.rule.score }

    private fun match(rule: Rule, e: ScanEvidence): RuleHit? {
        // A string rule cannot be judged without strings. Skipping it is
        // correct; treating it as "did not fire" would reward an unreadable APK.
        if (rule.needsDeepScan && !e.deepComplete) return null

        if (rule.permissionsAll.isNotEmpty() && !e.permissions.containsAll(rule.permissionsAll)) return null
        if (rule.permissionsAny.isNotEmpty() && rule.permissionsAny.none { it in e.permissions }) return null

        val matched = mutableListOf<String>()

        if (rule.stringsAll.isNotEmpty()) {
            val hits = rule.stringsAll.mapNotNull { needle -> findString(e, needle) }
            if (hits.size != rule.stringsAll.size) return null
            matched += hits
        }
        if (rule.stringsAny.isNotEmpty()) {
            val hits = rule.stringsAny.mapNotNull { needle -> findString(e, needle) }
            if (hits.isEmpty()) return null
            matched += hits
        }

        rule.entropyAbove?.let { if (e.maxEntropy < it) return null }
        rule.nativeLibsMin?.let { if (e.nativeLibCount < it) return null }
        if (rule.installerUnknown && !e.installerUnknown) return null
        if (rule.exportedUnprotected && !e.hasUnprotectedExported) return null

        // A rule with no conditions would fire on everything.
        if (isEmpty(rule)) return null

        return RuleHit(rule, matched.distinct().take(5))
    }

    private fun findString(e: ScanEvidence, needle: String): String? {
        val lower = needle.lowercase()
        return e.strings.firstOrNull { it.lowercase().contains(lower) }
    }

    private fun isEmpty(r: Rule): Boolean =
        r.permissionsAll.isEmpty() && r.permissionsAny.isEmpty() &&
            r.stringsAll.isEmpty() && r.stringsAny.isEmpty() &&
            r.entropyAbove == null && r.nativeLibsMin == null &&
            !r.installerUnknown && !r.exportedUnprotected
}
