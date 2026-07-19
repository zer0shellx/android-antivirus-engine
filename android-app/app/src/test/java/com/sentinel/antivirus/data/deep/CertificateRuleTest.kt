package com.sentinel.antivirus.data.deep

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Covers the certificate and signer conditions in the rule engine.
 *
 * The certificate is the closest thing Android has to an app identity, so these
 * rules carry weight — which makes their failure modes important. The tests that
 * matter most are the negative ones: an unreadable certificate must never
 * satisfy a condition by default.
 */
class CertificateRuleTest {

    private fun rule(
        id: String = "R",
        score: Int = 30,
        certDebug: Boolean = false,
        certExpired: Boolean = false,
        certSelfSigned: Boolean = false,
        certWeak: Boolean = false,
        keyBitsBelow: Int? = null,
        validityDaysBelow: Long? = null,
        signerChanged: Boolean = false,
        apiAny: List<String> = emptyList()
    ) = Rule(
        id = id, name = "test rule", category = "trojan", severity = "high",
        score = score, description = "d",
        apiCallsAny = apiAny,
        certDebug = certDebug, certExpired = certExpired, certSelfSigned = certSelfSigned,
        certWeakSignature = certWeak, certKeyBitsBelow = keyBitsBelow,
        certValidityDaysBelow = validityDaysBelow, signerChanged = signerChanged
    )

    private val readableCert = CertificateEvidence(
        fingerprintSha256 = "a".repeat(64),
        subject = "CN=Real Publisher",
        issuer = "CN=Real Publisher",
        selfSigned = true,
        keySizeBits = 2048,
        validityDays = 10_000,
        signatureAlgorithm = "SHA256withRSA",
        complete = true
    )

    // ---- the critical negative case ----------------------------------------

    @Test
    fun `an unreadable certificate satisfies no certificate condition`() {
        // CertificateEvidence.NONE has every boolean false, so a naive check
        // would read "not expired, not debug" as a clean bill of health. An APK
        // whose signature block cannot be read told us nothing at all.
        val evidence = ScanEvidence(certificate = CertificateEvidence.NONE, deepComplete = true)

        val rules = listOf(
            rule(id = "DEBUG", certDebug = true),
            rule(id = "EXPIRED", certExpired = true),
            rule(id = "WEAK", certWeak = true),
            rule(id = "SMALLKEY", keyBitsBelow = 2048),
            rule(id = "SHORT", validityDaysBelow = 365)
        )

        assertTrue(RuleEngine.evaluate(evidence, rules).isEmpty())
    }

    // ---- individual conditions ---------------------------------------------

    @Test
    fun `debug certificate fires only for a debug certificate`() {
        val debug = ScanEvidence(
            certificate = readableCert.copy(debugCertificate = true), deepComplete = true
        )
        val release = ScanEvidence(certificate = readableCert, deepComplete = true)
        val r = listOf(rule(certDebug = true))

        assertEquals(1, RuleEngine.evaluate(debug, r).size)
        assertTrue(RuleEngine.evaluate(release, r).isEmpty())
    }

    @Test
    fun `expired certificate fires only when expired`() {
        val expired = ScanEvidence(certificate = readableCert.copy(expired = true), deepComplete = true)
        val valid = ScanEvidence(certificate = readableCert, deepComplete = true)
        val r = listOf(rule(certExpired = true))

        assertEquals(1, RuleEngine.evaluate(expired, r).size)
        assertTrue(RuleEngine.evaluate(valid, r).isEmpty())
    }

    @Test
    fun `weak signature algorithm fires for SHA-1 but not SHA-256`() {
        val weak = ScanEvidence(
            certificate = readableCert.copy(weakSignatureAlgorithm = true), deepComplete = true
        )
        val strong = ScanEvidence(certificate = readableCert, deepComplete = true)
        val r = listOf(rule(certWeak = true))

        assertEquals(1, RuleEngine.evaluate(weak, r).size)
        assertTrue(RuleEngine.evaluate(strong, r).isEmpty())
    }

    @Test
    fun `key size threshold is exclusive and ignores an unknown size`() {
        val r = listOf(rule(keyBitsBelow = 2048))
        fun evidenceFor(bits: Int) =
            ScanEvidence(certificate = readableCert.copy(keySizeBits = bits), deepComplete = true)

        assertEquals(1, RuleEngine.evaluate(evidenceFor(1024), r).size)
        assertTrue(RuleEngine.evaluate(evidenceFor(2048), r).isEmpty())   // boundary is not "below"
        assertTrue(RuleEngine.evaluate(evidenceFor(4096), r).isEmpty())
        // 0 means we could not read the size -- not the same as "small".
        assertTrue(RuleEngine.evaluate(evidenceFor(0), r).isEmpty())
    }

    @Test
    fun `short validity fires below the threshold only`() {
        val r = listOf(rule(validityDaysBelow = 365))
        fun evidenceFor(days: Long) =
            ScanEvidence(certificate = readableCert.copy(validityDays = days), deepComplete = true)

        assertEquals(1, RuleEngine.evaluate(evidenceFor(30), r).size)
        assertTrue(RuleEngine.evaluate(evidenceFor(365), r).isEmpty())
        assertTrue(RuleEngine.evaluate(evidenceFor(10_000), r).isEmpty())
        assertTrue(RuleEngine.evaluate(evidenceFor(0), r).isEmpty())
    }

    @Test
    fun `signer change fires only when the key actually changed`() {
        val changed = ScanEvidence(certificate = readableCert, signerChanged = true, deepComplete = true)
        val same = ScanEvidence(certificate = readableCert, signerChanged = false, deepComplete = true)
        val r = listOf(rule(signerChanged = true))

        assertEquals(1, RuleEngine.evaluate(changed, r).size)
        assertTrue(RuleEngine.evaluate(same, r).isEmpty())
    }

    // ---- certificate rules must not need a deep scan ------------------------

    @Test
    fun `certificate rules fire without a completed dex walk`() {
        // The certificate lives in META-INF, so it is readable even when the DEX
        // is unreadable. Gating these behind deepComplete would throw away the
        // evidence exactly when the app is most suspicious.
        val evidence = ScanEvidence(
            certificate = readableCert.copy(debugCertificate = true),
            deepComplete = false
        )

        assertEquals(1, RuleEngine.evaluate(evidence, listOf(rule(certDebug = true))).size)
    }

    @Test
    fun `an api rule still requires a completed dex walk`() {
        val evidence = ScanEvidence(
            apiCalls = setOf("Ljava/lang/Runtime;->exec"),
            deepComplete = false
        )

        assertTrue(RuleEngine.evaluate(evidence, listOf(rule(apiAny = listOf("Runtime;->exec")))).isEmpty())
    }

    // ---- structural API matching -------------------------------------------

    @Test
    fun `api conditions match the resolved call list, not strings`() {
        // The string table mentions the API; the method table does not contain
        // it. Only the latter proves the code calls it.
        val mentionedOnly = ScanEvidence(
            strings = setOf("call Runtime;->exec to run the updater"),
            apiCalls = emptySet(),
            deepComplete = true
        )
        val actuallyCalls = ScanEvidence(
            apiCalls = setOf("Ljava/lang/Runtime;->exec"),
            deepComplete = true
        )
        val r = listOf(rule(apiAny = listOf("Ljava/lang/Runtime;->exec")))

        assertTrue(RuleEngine.evaluate(mentionedOnly, r).isEmpty())
        assertEquals(1, RuleEngine.evaluate(actuallyCalls, r).size)
    }

    @Test
    fun `api_calls_all requires every listed method`() {
        val rule = Rule(
            id = "CRYPTO_LOADER", name = "n", category = "trojan", severity = "high",
            score = 40, description = "d",
            apiCallsAll = listOf("Ljavax/crypto/Cipher;->doFinal"),
            apiCallsAny = listOf("Ldalvik/system/DexClassLoader;")
        )
        val cipherOnly = ScanEvidence(apiCalls = setOf("Ljavax/crypto/Cipher;->doFinal"), deepComplete = true)
        val both = ScanEvidence(
            apiCalls = setOf("Ljavax/crypto/Cipher;->doFinal", "Ldalvik/system/DexClassLoader;-><init>"),
            deepComplete = true
        )

        assertTrue(RuleEngine.evaluate(cipherOnly, listOf(rule)).isEmpty())
        assertEquals(1, RuleEngine.evaluate(both, listOf(rule)).size)
    }

    @Test
    fun `a rule with no conditions still never fires`() {
        val empty = Rule(id = "X", name = "n", category = "c", severity = "low", score = 5, description = "d")
        val evidence = ScanEvidence(certificate = readableCert, deepComplete = true)

        assertTrue(RuleEngine.evaluate(evidence, listOf(empty)).isEmpty())
    }
}
