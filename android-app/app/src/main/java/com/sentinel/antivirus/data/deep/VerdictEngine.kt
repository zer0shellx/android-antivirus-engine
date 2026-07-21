package com.sentinel.antivirus.data.deep

import com.sentinel.antivirus.data.SigMatch

/**
 * The single answer the scanner gives about an app.
 *
 * Ordered by severity. [UNKNOWN] exists so a scan that could not run has
 * somewhere to go other than [CLEAN] — an app we failed to read is not an app we
 * cleared, and collapsing those two is how an antivirus ends up lying.
 */
enum class Verdict {
    /** The scan could not complete. Nothing was established. */
    UNKNOWN,

    /** Checked, nothing of concern. */
    CLEAN,

    /** Some risky traits, not enough to accuse it. */
    SUSPICIOUS,

    /** Multiple strong indicators. Recommend removal. */
    HIGH_RISK,

    /** Hash matched a known threat. This is a fact, not an opinion. */
    MALICIOUS
}

/** A verdict, its score, and the human-readable reasons behind it. */
data class ScanVerdict(
    val verdict: Verdict,
    val score: Int,
    val reasons: List<String>,
    val signature: SigMatch? = null,
    val hits: List<RuleHit> = emptyList(),
    /**
     * The ML zero-day model's opinion over the same evidence, kept so the UI can
     * show the probability and the features that drove it. Null when the model
     * did not score (no deep scan). It informs the verdict but never appears in
     * [score], which is reserved for the rule engine.
     */
    val ml: MlPrediction? = null,
    /**
     * Third-party hash reputation (VirusTotal via the backend), kept so the UI
     * can show how many engines were consulted and how many flagged the file.
     * Null when reputation was not checked for this scan.
     */
    val reputation: ReputationEvidence? = null
) {
    val isThreat: Boolean get() = verdict == Verdict.MALICIOUS || verdict == Verdict.HIGH_RISK

    /**
     * The distinct MITRE ATT&CK techniques of every rule that fired.
     *
     * Lets a verdict be described in the standard technique vocabulary -- what
     * the app was caught *doing* -- and feeds the same identifiers the backend
     * exports in its STIX bundle.
     */
    val attackTechniques: List<String>
        get() = hits.flatMap { it.rule.attackTechniques }.distinct()
}

/**
 * Fuses every source of evidence into one verdict.
 *
 * Without this each scanner returns its own answer and the user is left to
 * reconcile them — "hash: no match" beside "risk: 68" is two facts and no
 * decision. Fusion is what turns evidence into an answer.
 *
 * The ordering rule matters more than the arithmetic: a signature match is a
 * *fact* about identity and outranks every heuristic, which are *guesses* about
 * behaviour. Summing them together would let a confirmed detection be diluted by
 * an app looking otherwise ordinary.
 */
object VerdictEngine {

    const val HIGH_RISK_SCORE = 70
    const val SUSPICIOUS_SCORE = 30

    /**
     * ML probability at which the model overrides an otherwise-clean verdict.
     *
     * High on purpose: the model is a prior, not a trained-and-validated
     * detector, so it only *raises* a clean verdict to suspicious when it is very
     * confident, and never lowers one. It is a second opinion that can catch a
     * zero-day the rules missed, not a vote that can clear a flagged app.
     */
    private const val ML_FLAG_THRESHOLD = 0.85

    fun decide(
        signature: SigMatch?,
        hits: List<RuleHit>,
        scanCompleted: Boolean,
        deepCompleted: Boolean,
        reputation: ReputationEvidence = ReputationEvidence.NONE,
        ml: MlPrediction = MlPrediction.NONE
    ): ScanVerdict {
        // Carried onto every verdict so the UI can show the evidence, not just
        // the reasons text. Null when the source had nothing to say.
        val repEvidence = reputation.takeIf { it.checked }
        val mlEvidence = ml.takeIf { it.scored }

        // 1. A known hash ends the discussion.
        if (signature != null) {
            return ScanVerdict(
                verdict = Verdict.MALICIOUS,
                score = 100,
                reasons = listOf("File hash matches known threat: ${signature.name} (${signature.category})"),
                signature = signature,
                hits = hits,
                reputation = repEvidence
            )
        }

        // 1b. A strong third-party consensus is the same kind of fact as a local
        //     hash match -- many independent engines agreeing on the exact bytes
        //     -- so it convicts here rather than being diluted into the score. A
        //     weaker reputation signal (one or two engines) is left to the rules,
        //     where it is weighed instead of trusted.
        if (reputation.knownMalicious) {
            return ScanVerdict(
                verdict = Verdict.MALICIOUS,
                score = 100,
                reasons = listOf(
                    "File hash flagged by ${reputation.malicious} third-party engines (VirusTotal)"
                ),
                hits = hits,
                reputation = repEvidence
            )
        }

        // 2. No hash, and we never actually read the file: say so.
        if (!scanCompleted) {
            return ScanVerdict(
                verdict = Verdict.UNKNOWN,
                score = 0,
                reasons = listOf("Scan could not complete — this app has NOT been checked")
            )
        }

        val score = hits.sumOf { it.rule.score }.coerceAtMost(99) // never 100: that is reserved for a hash match
        val reasons = hits.map { hit ->
            buildString {
                append(hit.rule.name)
                if (hit.matchedStrings.isNotEmpty()) {
                    append(" (")
                    append(hit.matchedStrings.joinToString(", ") { it.take(48) })
                    append(")")
                }
            }
        }.toMutableList()

        // 3. Heuristics only. Be explicit that a clean result from a shallow scan
        //    is a weaker claim than one from a full analysis.
        if (!deepCompleted && score < SUSPICIOUS_SCORE) {
            return ScanVerdict(
                verdict = Verdict.CLEAN,
                score = score,
                reasons = listOf("No signature match; no risky behaviour in the manifest") +
                    "Code was not analysed — signature and manifest checks only",
                hits = hits,
                ml = mlEvidence,
                reputation = repEvidence
            )
        }

        var verdict = when {
            score >= HIGH_RISK_SCORE -> Verdict.HIGH_RISK
            score >= SUSPICIOUS_SCORE -> Verdict.SUSPICIOUS
            else -> Verdict.CLEAN
        }

        // The ML second opinion. It can lift a clean verdict to suspicious when
        // it is very confident -- the zero-day the rules did not name -- but it
        // never clears a flagged app, because a prior should not overrule
        // evidence, only add to it.
        if (ml.scored && verdict == Verdict.CLEAN && ml.probability >= ML_FLAG_THRESHOLD) {
            verdict = Verdict.SUSPICIOUS
            reasons += "ML model flags this as likely malware " +
                "(${(ml.probability * 100).toInt()}%: ${ml.topFactors.joinToString(", ")})"
        } else if (ml.scored && ml.probability >= SUSPICIOUS_SCORE / 100.0) {
            reasons += "ML risk ${(ml.probability * 100).toInt()}%"
        }

        if (verdict == Verdict.CLEAN && reasons.isEmpty()) {
            reasons += "No signature match; no rules triggered"
        }

        return ScanVerdict(
            verdict = verdict, score = score, reasons = reasons, hits = hits,
            ml = mlEvidence, reputation = repEvidence
        )
    }
}
