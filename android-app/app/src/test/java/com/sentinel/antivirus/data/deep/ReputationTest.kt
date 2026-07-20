package com.sentinel.antivirus.data.deep

import com.sentinel.antivirus.data.SigMatch
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Covers how third-party reputation feeds the verdict.
 *
 * The design question these pin: a reputation result is not one more heuristic.
 * A strong consensus is a fact about the exact bytes, like a local hash match,
 * and must convict; a weak one is a guess, and must only add weight. Getting
 * that boundary wrong turns either into a false negative or a false positive on
 * the strength of a single disagreeing engine.
 */
class ReputationTest {

    // ---- the evidence type's own logic -------------------------------------

    @Test
    fun `an unchecked result is never treated as clean`() {
        // "We could not ask" -- no key, offline -- must not read as "nothing
        // found". Every derived flag stays false.
        val none = ReputationEvidence.NONE

        assertFalse(none.checked)
        assertFalse(none.knownMalicious)
        assertFalse(none.flagged)
    }

    @Test
    fun `zero detections on a checked hash is a real clean answer`() {
        val clean = ReputationEvidence(checked = true, malicious = 0, harmless = 60)

        assertFalse(clean.knownMalicious)
        assertFalse(clean.flagged)
    }

    @Test
    fun `a strong consensus is known-malicious`() {
        val strong = ReputationEvidence(checked = true, malicious = 40)

        assertTrue(strong.knownMalicious)
        assertTrue(strong.flagged)
    }

    @Test
    fun `a couple of detections are flagged but not convicting`() {
        val weak = ReputationEvidence(checked = true, malicious = 2)

        assertFalse("two engines must not convict alone", weak.knownMalicious)
        assertTrue(weak.flagged)
    }

    @Test
    fun `an unchecked result with a stale count is still not malicious`() {
        // Defensive: even if counts were somehow populated, checked=false wins.
        val bogus = ReputationEvidence(checked = false, malicious = 99)

        assertFalse(bogus.knownMalicious)
    }

    // ---- the verdict engine ------------------------------------------------

    @Test
    fun `a strong consensus convicts like a signature`() {
        val verdict = VerdictEngine.decide(
            signature = null,
            hits = emptyList(),
            scanCompleted = true,
            deepCompleted = false,
            reputation = ReputationEvidence(checked = true, malicious = 30)
        )

        assertEquals(Verdict.MALICIOUS, verdict.verdict)
        assertEquals(100, verdict.score)
        assertTrue(verdict.reasons.first().contains("30"))
    }

    @Test
    fun `a weak reputation does not convict on its own in the verdict engine`() {
        // Two engines with no other evidence is not a MALICIOUS verdict. It is
        // left to the rules, which score it as suspicious, not decisive.
        val verdict = VerdictEngine.decide(
            signature = null,
            hits = emptyList(),
            scanCompleted = true,
            deepCompleted = true,
            reputation = ReputationEvidence(checked = true, malicious = 2)
        )

        assertFalse(verdict.verdict == Verdict.MALICIOUS)
    }

    @Test
    fun `a local signature still outranks reputation`() {
        // Both point to malware; the local match is the one named, since it is
        // the more specific fact and needs no network.
        val sig = SigMatch(name = "Test.Trojan", category = "trojan", severity = "high", matchedHashType = "sha256")
        val verdict = VerdictEngine.decide(
            signature = sig,
            hits = emptyList(),
            scanCompleted = true,
            deepCompleted = false,
            reputation = ReputationEvidence(checked = true, malicious = 30)
        )

        assertEquals(Verdict.MALICIOUS, verdict.verdict)
        assertTrue(verdict.reasons.first().contains("Test.Trojan"))
    }

    // ---- the moderate-band rule --------------------------------------------

    @Test
    fun `the partial-detection rule fires on a few engines`() {
        val rule = Rule(
            id = "R", name = "n", category = "trojan", severity = "high",
            score = 45, description = "d", reputationMaliciousMin = 2
        )
        val evidence = ScanEvidence(
            reputation = ReputationEvidence(checked = true, malicious = 3),
            deepComplete = true
        )

        val hits = RuleEngine.evaluate(evidence, listOf(rule))

        assertEquals(1, hits.size)
        assertTrue(hits[0].matchedStrings.any { it.contains("3 engines") })
    }

    @Test
    fun `the partial-detection rule ignores a single engine`() {
        val rule = Rule(
            id = "R", name = "n", category = "trojan", severity = "high",
            score = 45, description = "d", reputationMaliciousMin = 2
        )
        val evidence = ScanEvidence(
            reputation = ReputationEvidence(checked = true, malicious = 1),
            deepComplete = true
        )

        assertTrue(RuleEngine.evaluate(evidence, listOf(rule)).isEmpty())
    }

    // ---- flagged domains/IPs the app carries --------------------------------

    @Test
    fun `a known-malicious endpoint in the app fires its rule`() {
        val evidence = ScanEvidence(
            reputation = ReputationEvidence(
                checked = true, flaggedIndicators = listOf("c2.evil.tk")
            ),
            deepComplete = true
        )
        val rule = Rule(
            id = "E", name = "n", category = "trojan", severity = "high",
            score = 50, description = "d", reputationBadIndicator = true
        )

        val hits = RuleEngine.evaluate(evidence, listOf(rule))

        assertEquals(1, hits.size)
        assertTrue(hits[0].matchedStrings.any { it.contains("c2.evil.tk") })
    }

    @Test
    fun `the endpoint rule does not fire when nothing was flagged`() {
        val evidence = ScanEvidence(
            reputation = ReputationEvidence(checked = true, flaggedIndicators = emptyList()),
            deepComplete = true
        )
        val rule = Rule(
            id = "E", name = "n", category = "trojan", severity = "high",
            score = 50, description = "d", reputationBadIndicator = true
        )

        assertTrue(RuleEngine.evaluate(evidence, listOf(rule)).isEmpty())
    }

    @Test
    fun `a reputation rule cannot fire on an unchecked result`() {
        // The reputation lookup did not run. "Not asked" must never satisfy a
        // "engines flagged this" rule.
        val rule = Rule(
            id = "R", name = "n", category = "trojan", severity = "high",
            score = 45, description = "d", reputationMaliciousMin = 2
        )
        val evidence = ScanEvidence(reputation = ReputationEvidence.NONE, deepComplete = true)

        assertTrue(RuleEngine.evaluate(evidence, listOf(rule)).isEmpty())
    }

    @Test
    fun `a reputation rule does not require a deep scan`() {
        // Reputation is keyed only by the hash, so it is available on the fast
        // path -- a reputation rule must fire even when the code was not read.
        val rule = Rule(
            id = "R", name = "n", category = "trojan", severity = "high",
            score = 45, description = "d", reputationMaliciousMin = 2
        )

        assertFalse("reputation rules should not need the DEX", rule.needsDeepScan)
    }
}
