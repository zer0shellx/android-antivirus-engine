package com.sentinel.antivirus.data.deep

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Covers what happens after a rule bundle's signature checks out.
 *
 * The signature answers one question — did this come from us — and none of the
 * others. It cannot tell whether the bundle is current, or whether it still
 * contains any rules. Both gaps are exploitable with a response that was
 * genuinely signed, so they are checked here rather than assumed away.
 */
class RuleUpdateTest {

    private fun rule(id: String, score: Int = 30) = """
        {
          "id": "$id",
          "name": "Rule $id",
          "category": "trojan",
          "severity": "medium",
          "score": $score,
          "description": "A rule used to exercise bundle handling in tests.",
          "permissions_any": ["SMS"]
        }
    """.trimIndent()

    private fun bundle(
        version: Int,
        ids: List<String> = listOf("ALPHA", "BETA"),
        revoked: List<String> = emptyList()
    ) = """
        {
          "version": $version,
          "rules": [${ids.joinToString(",") { rule(it) }}],
          "revoked": [${revoked.joinToString(",") { "\"$it\"" }}]
        }
    """.trimIndent()

    // ---- the bundle parses at all ------------------------------------------

    @Test
    fun `a well-formed bundle parses`() {
        val parsed = RuleDb.parse(bundle(version = 7))

        assertNotNull(parsed)
        assertEquals(7, parsed!!.version)
        assertEquals(listOf("ALPHA", "BETA"), parsed.rules.map { it.id })
    }

    @Test
    fun `malformed json is refused rather than guessed at`() {
        assertNull(RuleDb.parse("{\"version\": 7, \"rules\":"))
        assertNull(RuleDb.parse("not json at all"))
        assertNull(RuleDb.parse(null))
    }

    @Test
    fun `a bundle with no version is refused`() {
        // Without a version there is no way to tell forward from backward, so
        // accepting it would silently disable the rollback check.
        assertNull(RuleDb.parse("""{"rules": [${rule("ALPHA")}]}"""))
    }

    // ---- anti-rollback -----------------------------------------------------

    @Test
    fun `a newer bundle is accepted`() {
        assertNotNull(RuleDb.accept(currentVersion = 5, body = bundle(version = 6)))
    }

    @Test
    fun `an older bundle is refused`() {
        // The attack this exists for: last month's response is still validly
        // signed, so replaying it verifies perfectly and quietly restores rules
        // we have since corrected -- along with any rule the backend revoked,
        // since the revocation lives in the bundle that replaced it.
        assertNull(RuleDb.accept(currentVersion = 9, body = bundle(version = 8)))
    }

    @Test
    fun `the same version is accepted as a retry`() {
        // A re-sent identical bundle is not a downgrade, and refusing it would
        // make an interrupted sync unrecoverable until the backend bumped.
        assertNotNull(RuleDb.accept(currentVersion = 5, body = bundle(version = 5)))
    }

    @Test
    fun `a far-future version is still just accepted`() {
        // There is no upper bound to enforce: the signature already proves the
        // backend chose this number, and inventing a ceiling would break the
        // day it is legitimately crossed.
        assertNotNull(RuleDb.accept(currentVersion = 5, body = bundle(version = 500)))
    }

    // ---- an empty bundle must not disarm the scanner -----------------------

    @Test
    fun `a bundle with no rules is refused`() {
        val empty = """{"version": 99, "rules": [], "revoked": []}"""

        // This verifies perfectly and detects nothing. Accepting it would let a
        // single truncated file turn the heuristics off while the app carried on
        // reporting the device protected.
        assertNull(RuleDb.accept(currentVersion = 5, body = empty))
    }

    @Test
    fun `a bundle whose rules all fail to parse is refused`() {
        // Same outcome by a different route: the array is populated, but nothing
        // in it survives parsing, so the result is an unarmed scanner.
        val garbage = """{"version": 99, "rules": [{"nope": 1}, {"also": 2}]}"""

        assertNull(RuleDb.accept(currentVersion = 5, body = garbage))
    }

    // ---- emergency revocation ----------------------------------------------

    @Test
    fun `a revoked rule is dropped from the active set`() {
        // The recovery path for a rule that turns out to flag a popular app:
        // kill it at the next sync rather than waiting on a store review.
        val parsed = RuleDb.accept(
            currentVersion = 1,
            body = bundle(version = 2, ids = listOf("ALPHA", "BETA"), revoked = listOf("BETA"))
        )

        assertNotNull(parsed)
        assertEquals(listOf("ALPHA"), parsed!!.active.map { it.id })
        assertTrue(parsed.revoked.contains("BETA"))
    }

    @Test
    fun `revoking every rule is refused`() {
        // Otherwise revocation becomes the disarm switch that the empty-bundle
        // check exists to prevent -- the same outcome, one level of indirection.
        // The emptiness has to be measured after revocation for this to hold.
        assertNull(
            RuleDb.accept(
                currentVersion = 1,
                body = bundle(version = 2, ids = listOf("ALPHA"), revoked = listOf("ALPHA"))
            )
        )
    }

    @Test
    fun `revoking all but one rule is still accepted`() {
        // The refusal above must be about reaching zero, not about revoking a
        // lot -- withdrawing a bad rule is the feature working.
        val parsed = RuleDb.accept(
            currentVersion = 1,
            body = bundle(
                version = 2,
                ids = listOf("ALPHA", "BETA"),
                revoked = listOf("ALPHA")
            )
        )

        assertNotNull(parsed)
        assertEquals(listOf("BETA"), parsed!!.active.map { it.id })
    }

    @Test
    fun `revoking an id that is not present is harmless`() {
        val parsed = RuleDb.accept(
            currentVersion = 1,
            body = bundle(version = 2, ids = listOf("ALPHA"), revoked = listOf("NEVER_SHIPPED"))
        )

        assertNotNull(parsed)
        assertEquals(listOf("ALPHA"), parsed!!.active.map { it.id })
    }

    @Test
    fun `an absent revoked list means nothing is revoked`() {
        // Older backends do not send the field. That must read as "nothing
        // withdrawn", never as a parse failure that rejects the whole bundle.
        val noField = """{"version": 3, "rules": [${rule("ALPHA")}]}"""

        val parsed = RuleDb.accept(currentVersion = 1, body = noField)

        assertNotNull(parsed)
        assertTrue(parsed!!.revoked.isEmpty())
        assertEquals(listOf("ALPHA"), parsed.active.map { it.id })
    }

    // ---- a revoked rule really stops firing ---------------------------------

    @Test
    fun `a revoked rule cannot produce a hit`() {
        // The list is only meaningful if the engine never sees the rule. This
        // checks the outcome rather than the bookkeeping.
        val parsed = RuleDb.accept(
            currentVersion = 1,
            body = bundle(version = 2, ids = listOf("ALPHA", "BETA"), revoked = listOf("ALPHA"))
        )!!
        val evidence = ScanEvidence(permissions = setOf("SMS"), deepComplete = true)

        val hits = RuleEngine.evaluate(evidence, parsed.active)

        assertEquals(listOf("BETA"), hits.map { it.rule.id })
    }
}
