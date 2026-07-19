package com.sentinel.antivirus.data.deep

import java.io.ByteArrayInputStream
import java.io.File
import java.security.MessageDigest
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateFactory
import java.security.cert.CertificateNotYetValidException
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.util.Date
import java.util.zip.ZipFile

/**
 * What the signing certificate says about an APK.
 *
 * Every Android app is signed, and the signer is the closest thing the platform
 * has to an identity: the OS refuses to update an app unless the new build
 * carries the *same* signer. That makes the certificate fingerprint a stable
 * handle for "who made this", which the package name is not — anyone can call
 * their app `com.whatsapp`, but only WhatsApp's key can sign it.
 *
 * All of these are facts, not accusations. Judging them is [RuleEngine]'s job.
 */
data class CertificateEvidence(
    /** SHA-256 of the DER-encoded certificate. The signer's stable identity. */
    val fingerprintSha256: String? = null,
    /** Who the certificate claims to belong to. Self-asserted, never verified. */
    val subject: String? = null,
    val issuer: String? = null,
    /** True when subject == issuer, which is the norm for Android, not a red flag alone. */
    val selfSigned: Boolean = false,
    /** Android's debug key. Signals an app that was never meant to ship. */
    val debugCertificate: Boolean = false,
    val expired: Boolean = false,
    val notYetValid: Boolean = false,
    /** Validity span in days. A certificate valid for a week is not a real release key. */
    val validityDays: Long = 0,
    val keyAlgorithm: String? = null,
    /** RSA/DSA modulus bits, or EC field size. Below 2048 RSA is weak by modern rules. */
    val keySizeBits: Int = 0,
    val signatureAlgorithm: String? = null,
    /** SHA-1 or MD5 based signing. Both are broken for collision resistance. */
    val weakSignatureAlgorithm: Boolean = false,
    /** How many certificates signed this APK. */
    val signerCount: Int = 0,
    /** False when no certificate could be read at all. */
    val complete: Boolean = false
) {
    companion object {
        val NONE = CertificateEvidence()
    }
}

/**
 * Reads and characterises an APK's signing certificate.
 *
 * Parses the PKCS#7 block in the META-INF signature block (.RSA, .DSA or .EC) — the v1 (JAR) signature.
 * Android also has v2/v3/v4 schemes that live in the APK Signing Block outside
 * the zip entries, but virtually every real APK still carries a v1 block for
 * compatibility, and reading it needs no dependency beyond the JDK.
 *
 * This does **not** verify that the signature is cryptographically valid over
 * the archive contents — the platform already refuses to install an APK whose
 * signature does not verify, so re-checking it here would be redundant. What
 * matters to a scanner is *who* signed and *what kind* of key they used.
 */
object CertificateAnalyzer {

    /** Android's public debug key subject. Apps signed with it were never meant to ship. */
    private const val ANDROID_DEBUG_SUBJECT = "CN=Android Debug"

    private val SIGNATURE_EXTENSIONS = setOf(".RSA", ".DSA", ".EC")

    /** Hash algorithms that are broken for collision resistance. */
    private val WEAK_HASHES = listOf("MD2", "MD5", "SHA1", "SHA-1")

    fun analyze(apk: File): CertificateEvidence = try {
        ZipFile(apk).use { zip -> read(zip) }
    } catch (_: Exception) {
        CertificateEvidence.NONE
    }

    private fun read(zip: ZipFile): CertificateEvidence {
        val certs = mutableListOf<X509Certificate>()

        val entries = zip.entries()
        while (entries.hasMoreElements()) {
            val entry = entries.nextElement()
            val name = entry.name.uppercase()
            if (!name.startsWith("META-INF/")) continue
            if (SIGNATURE_EXTENSIONS.none { name.endsWith(it) }) continue

            val bytes = runCatching { zip.getInputStream(entry).use { it.readBytes() } }
                .getOrNull() ?: continue

            // CertificateFactory reads the certificates out of a PKCS#7
            // SignedData block directly, so we do not need an ASN.1 parser.
            runCatching {
                CertificateFactory.getInstance("X.509")
                    .generateCertificates(ByteArrayInputStream(bytes))
                    .filterIsInstance<X509Certificate>()
            }.getOrNull()?.let(certs::addAll)
        }

        if (certs.isEmpty()) return CertificateEvidence.NONE
        return describe(certs)
    }

    /** Turn the signing certificate into the facts a rule can be written against. */
    fun describe(certs: List<X509Certificate>): CertificateEvidence {
        // The first certificate is the signer; any others are the chain above it.
        val cert = certs.first()
        val subject = runCatching { cert.subjectX500Principal.name }.getOrNull()
        val issuer = runCatching { cert.issuerX500Principal.name }.getOrNull()

        val now = Date()
        var expired = false
        var notYetValid = false
        try {
            cert.checkValidity(now)
        } catch (_: CertificateExpiredException) {
            expired = true
        } catch (_: CertificateNotYetValidException) {
            notYetValid = true
        } catch (_: Exception) {
            // Unreadable validity: leave both false rather than guess.
        }

        val validityDays = runCatching {
            (cert.notAfter.time - cert.notBefore.time) / 86_400_000L
        }.getOrDefault(0L)

        val sigAlg = runCatching { cert.sigAlgName }.getOrNull()
        val upperSig = sigAlg?.uppercase().orEmpty()

        return CertificateEvidence(
            fingerprintSha256 = fingerprint(cert),
            subject = subject,
            issuer = issuer,
            selfSigned = subject != null && subject == issuer,
            // Match on the debug CN rather than a fingerprint: the debug key is
            // regenerated per machine, so its fingerprint is not constant.
            debugCertificate = subject?.contains(ANDROID_DEBUG_SUBJECT, ignoreCase = true) == true,
            expired = expired,
            notYetValid = notYetValid,
            validityDays = validityDays,
            keyAlgorithm = runCatching { cert.publicKey.algorithm }.getOrNull(),
            keySizeBits = keySize(cert),
            signatureAlgorithm = sigAlg,
            weakSignatureAlgorithm = WEAK_HASHES.any { upperSig.contains(it) },
            signerCount = certs.size,
            complete = true
        )
    }

    /** SHA-256 over the DER encoding — the same value `apksigner` reports. */
    private fun fingerprint(cert: X509Certificate): String? = runCatching {
        MessageDigest.getInstance("SHA-256")
            .digest(cert.encoded)
            .joinToString("") { "%02x".format(it) }
    }.getOrNull()

    private fun keySize(cert: X509Certificate): Int = runCatching {
        when (val key = cert.publicKey) {
            is RSAPublicKey -> key.modulus.bitLength()
            is ECPublicKey -> key.params.curve.field.fieldSize
            else -> 0
        }
    }.getOrDefault(0)
}
