package com.sentinel.antivirus.data

import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Pins the crypto contract between the FastAPI backend and this app.
 *
 * [signatureFromBackend] was produced by `backend/app/infrastructure/signing.py`
 * signing [payload] with the committed keypair. Python and Java must agree on
 * the DER signature encoding and the P-256 curve; if they ever drift, sync
 * breaks only on a real device, so it is pinned here instead.
 *
 * Regenerate after `python signatures/keygen.py --force`:
 *
 *     cd backend && ./.venv/Scripts/python.exe -c "
 *     from pathlib import Path
 *     from app.infrastructure.signing import BundleSigner
 *     s = BundleSigner.from_pem_file(Path('signing_key.pem'))
 *     print(s.sign_b64(b'{\"version\":3,\"signatures\":[]}'))"
 */
class BundleVerifierTest {

    private val payload = """{"version":3,"signatures":[]}""".toByteArray()

    private val signatureFromBackend =
        "MEUCIQDfWgZeMbkuZmkVROKXp7ZNFPwkAH2WLP+0hzOzMF4oKQIgBfLBAhNP+W4EqVBD/Jxj6e+PVFWM/BuwV/mzmxyaOOE="

    /** The same key the APK ships in assets, read from source rather than a copy. */
    private val publicKeyPem = File("src/main/assets/signing_key.pub").readText()

    private fun publicKey() =
        Ecdsa.publicKeyFromDer(java.util.Base64.getDecoder().decode(Ecdsa.pemBody(publicKeyPem)))

    private fun decode(b64: String): ByteArray = java.util.Base64.getDecoder().decode(b64)

    @Test
    fun `bundled public key parses`() {
        assertNotNull("assets/signing_key.pub is missing or malformed", publicKey())
    }

    @Test
    fun `accepts a real signature produced by the python backend`() {
        assertTrue(Ecdsa.verify(publicKey()!!, payload, decode(signatureFromBackend)))
    }

    @Test
    fun `rejects a bundle whose bytes were altered in transit`() {
        val tampered = """{"version":3,"signatures":[{"evil":1}]}""".toByteArray()

        assertFalse(Ecdsa.verify(publicKey()!!, tampered, decode(signatureFromBackend)))
    }

    @Test
    fun `rejects a signature that does not match the payload`() {
        val otherSignature = decode(signatureFromBackend).clone().also { it[it.size - 1]++ }

        assertFalse(Ecdsa.verify(publicKey()!!, payload, otherSignature))
    }

    @Test
    fun `rejects empty and garbage signatures rather than throwing`() {
        assertFalse(Ecdsa.verify(publicKey()!!, payload, ByteArray(0)))
        assertFalse(Ecdsa.verify(publicKey()!!, payload, byteArrayOf(1, 2, 3)))
    }

    @Test
    fun `pemBody strips armour and whitespace`() {
        val body = Ecdsa.pemBody(publicKeyPem)

        assertFalse(body.contains("-----"))
        assertFalse(body.contains("\n"))
    }
}
