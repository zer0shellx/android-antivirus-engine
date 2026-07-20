package com.sentinel.antivirus.data.deep

import com.sentinel.antivirus.data.SigMatch
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Covers per-rule MITRE ATT&CK tagging.
 *
 * Each rule can name the exact technique it catches, and a verdict collects the
 * techniques of every rule that fired -- so a detection can be described in the
 * standard vocabulary defenders use, and feeds the same ids the backend exports
 * in STIX. These pin the parsing and the aggregation.
 */
class AttackTaggingTest {

    @Test
    fun `a rule parses its attack techniques from json`() {
        val json = """
            {"version":1,"rules":[{
              "id":"SMS_X","name":"n","category":"trojan","severity":"high",
              "score":40,"description":"reads and forwards one-time codes silently",
              "attack":["T1636.004","T1582"],
              "permissions_any":["SMS"]
            }]}
        """.trimIndent()

        val rule = RuleDb.parse(json)!!.rules.single()

        assertEquals(listOf("T1636.004", "T1582"), rule.attackTechniques)
    }

    @Test
    fun `a rule with no attack tag has an empty list`() {
        val json = """
            {"version":1,"rules":[{
              "id":"X","name":"n","category":"c","severity":"low",
              "score":10,"description":"a rule with no attack mapping at all here",
              "permissions_any":["SMS"]
            }]}
        """.trimIndent()

        assertTrue(RuleDb.parse(json)!!.rules.single().attackTechniques.isEmpty())
    }

    @Test
    fun `a verdict aggregates the techniques of every fired rule`() {
        val evidence = ScanEvidence(permissions = setOf("SMS", "Accessibility"), deepComplete = true)
        val rules = listOf(
            Rule(
                id = "A", name = "sms", category = "trojan", severity = "high", score = 40,
                description = "d", attackTechniques = listOf("T1636.004"),
                permissionsAll = listOf("SMS")
            ),
            Rule(
                id = "B", name = "a11y", category = "spyware", severity = "high", score = 40,
                description = "d", attackTechniques = listOf("T1417", "T1636.004"),
                permissionsAll = listOf("Accessibility")
            )
        )

        val hits = RuleEngine.evaluate(evidence, rules)
        val verdict = VerdictEngine.decide(null, hits, scanCompleted = true, deepCompleted = true)

        // Distinct across both rules; the shared T1636.004 appears once.
        assertEquals(setOf("T1636.004", "T1417"), verdict.attackTechniques.toSet())
    }

    @Test
    fun `a signature verdict has no techniques`() {
        // A hash match convicts without any rule, so it carries no ATT&CK tags.
        val sig = SigMatch(name = "X", category = "trojan", severity = "high", matchedHashType = "sha256")
        val verdict = VerdictEngine.decide(sig, emptyList(), scanCompleted = true, deepCompleted = false)

        assertTrue(verdict.attackTechniques.isEmpty())
    }
}
