package com.sentinel.antivirus.data.deep

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Covers the on-device ML classifier.
 *
 * The maths (sigmoid, weighted sum) and the behaviour (benign scores low,
 * malicious scores high, more evidence never lowers the score) are pinned here
 * without a device. What is NOT claimed is a real detection rate — the default
 * weights are an expert prior, and only a labelled corpus could turn these into
 * validated accuracy numbers. These tests prove the model does what a model
 * should, not that the prior is correct.
 */
class ZeroDayClassifierTest {

    private fun benign() = ScanEvidence(deepComplete = true)

    private fun malicious() = ScanEvidence(
        deepComplete = true,
        permissions = setOf("SMS", "Accessibility", "Overlay"),
        apiCalls = setOf(
            "Ldalvik/system/DexClassLoader;->loadClass",
            "Ljava/lang/Runtime;->exec"
        ),
        installerUnknown = true,
        maxEntropy = 7.9,
        nativeLibCount = 2,
        evasion = EvasionEvidence(
            complete = true, obfuscationScore = 90, packers = listOf("Jiagu"),
            emulatorChecks = listOf("goldfish"),
            hiddenPayloads = listOf(HiddenPayload("assets/x", "dex"))
        ),
        taint = TaintEvidence(true, listOf(TaintFlow("device-id", "network", "Lx;->a"))),
        ioc = IocEvidence(
            suspiciousTlds = setOf("evil.tk"), cryptoAddresses = setOf("1abc")
        ),
        signerChanged = true
    )

    // ---- the model behaves like a model -------------------------------------

    @Test
    fun `a benign app scores low`() {
        val p = ZeroDayClassifier.classify(benign())

        assertTrue(p.scored)
        assertTrue("benign should be well below 0.5, was ${p.probability}", p.probability < 0.2)
    }

    @Test
    fun `a heavily malicious app scores high`() {
        val p = ZeroDayClassifier.classify(malicious())

        assertTrue("malicious should be well above 0.5, was ${p.probability}", p.probability > 0.85)
    }

    @Test
    fun `the score is a probability between zero and one`() {
        listOf(benign(), malicious()).forEach {
            val p = ZeroDayClassifier.classify(it).probability
            assertTrue(p in 0.0..1.0)
        }
    }

    @Test
    fun `adding a malicious feature never lowers the score`() {
        // Monotonicity: every feature has a non-negative weight, so more evidence
        // can only raise suspicion. A model that dropped on more red flags would
        // be broken.
        val base = ScanEvidence(deepComplete = true, installerUnknown = true)
        val more = base.copy(
            taint = TaintEvidence(true, listOf(TaintFlow("contacts", "network", null)))
        )

        assertTrue(
            ZeroDayClassifier.classify(more).probability >=
                ZeroDayClassifier.classify(base).probability
        )
    }

    @Test
    fun `top factors name the strongest signals`() {
        val p = ZeroDayClassifier.classify(malicious())

        assertTrue(p.topFactors.isNotEmpty())
        // The heaviest features present should surface (reputation is absent here,
        // so taint/hidden-payload/signer lead).
        assertTrue(
            "expected a strong factor, got ${p.topFactors}",
            p.topFactors.any { it in setOf("taint_flow", "hidden_payload", "signer_anomaly") }
        )
    }

    // ---- honest gating ------------------------------------------------------

    @Test
    fun `without a deep scan it refuses to score`() {
        // A shallow scan has almost no features, so a number here would compare a
        // fully-analysed app with a barely-read one. Better to say "not scored".
        val p = ZeroDayClassifier.classify(ScanEvidence(deepComplete = false))

        assertFalse(p.scored)
    }

    // ---- feature extraction -------------------------------------------------

    @Test
    fun `features are all within zero to one`() {
        val f = ZeroDayClassifier.features(malicious())

        assertTrue(f.values.all { it in 0.0..1.0 })
    }

    @Test
    fun `a clean app has all-zero features`() {
        val f = ZeroDayClassifier.features(benign())

        assertTrue("clean features should be zero: $f", f.values.all { it == 0.0 })
    }

    // ---- verdict integration ------------------------------------------------

    @Test
    fun `a very confident model lifts a clean verdict to suspicious`() {
        val strong = MlPrediction(scored = true, probability = 0.95, topFactors = listOf("taint_flow"))

        val verdict = VerdictEngine.decide(
            signature = null, hits = emptyList(), scanCompleted = true,
            deepCompleted = true, ml = strong
        )

        assertEquals(Verdict.SUSPICIOUS, verdict.verdict)
        assertTrue(verdict.reasons.any { it.contains("ML model flags") })
    }

    @Test
    fun `the model never clears a rule-flagged app`() {
        // A confident-benign model prediction must not lower a verdict the rules
        // raised. The model only ever adds suspicion.
        val ruleHit = RuleHit(
            Rule(id = "R", name = "bad", category = "trojan", severity = "high",
                score = 80, description = "d"),
            listOf("evidence")
        )
        val calmModel = MlPrediction(scored = true, probability = 0.01, topFactors = emptyList())

        val verdict = VerdictEngine.decide(
            signature = null, hits = listOf(ruleHit), scanCompleted = true,
            deepCompleted = true, ml = calmModel
        )

        assertEquals(Verdict.HIGH_RISK, verdict.verdict)
    }
}
