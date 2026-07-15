package com.sentinel.antivirus.data

import android.content.Context
import android.util.Base64
import java.security.KeyFactory
import java.security.PublicKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

/**
 * Checks that a signature bundle really came from our backend before the
 * scanner will trust it.
 *
 * Without this the app believes whatever the network hands it, so anyone who
 * can intercept the connection — public Wi-Fi, a hostile DNS server, a proxy —
 * can push definitions that mark real malware clean. An antivirus that can be
 * lied to is worse than none, because the user trusts it.
 *
 * The backend signs the exact bytes of each `GET /signatures` response with an
 * ECDSA P-256 key (`signatures/keygen.py`) and sends the signature in the
 * `X-Signature` header. Only the matching public key, compiled into the APK,
 * can validate it. ECDSA rather than Ed25519 because the platform JCA only
 * gained Ed25519 at API 33 and this app supports 24+.
 *
 * Fails closed: anything unexpected — no signature, no key, a bad key, a
 * mismatch — means the bundle is rejected.
 *
 * The Android-specific glue lives here; the crypto itself is in [Ecdsa] so it
 * can be tested on the JVM against real backend-produced signatures.
 */
object BundleVerifier {

    private const val PUBLIC_KEY_ASSET = "signing_key.pub"

    @Volatile
    private var cachedKey: PublicKey? = null

    /**
     * True when [payload] carries a valid signature from our backend.
     *
     * @param payload the exact response bytes received, not a re-serialization
     * @param signatureB64 the `X-Signature` header, base64 DER
     */
    fun verify(ctx: Context, payload: ByteArray, signatureB64: String?): Boolean {
        if (signatureB64.isNullOrBlank()) return false
        val key = publicKey(ctx) ?: return false
        return try {
            Ecdsa.verify(key, payload, Base64.decode(signatureB64, Base64.DEFAULT))
        } catch (_: Exception) {
            false
        }
    }

    /** Parsed once and cached; the key ships in the APK and cannot change at runtime. */
    private fun publicKey(ctx: Context): PublicKey? {
        cachedKey?.let { return it }
        return synchronized(this) {
            cachedKey ?: loadPublicKey(ctx)?.also { cachedKey = it }
        }
    }

    private fun loadPublicKey(ctx: Context): PublicKey? = try {
        val pem = ctx.assets.open(PUBLIC_KEY_ASSET).bufferedReader().use { it.readText() }
        // android.util.Base64 rather than java.util.Base64, which needs API 26
        // and would crash the 24-25 devices this app still supports.
        Ecdsa.publicKeyFromDer(Base64.decode(Ecdsa.pemBody(pem), Base64.DEFAULT))
    } catch (_: Exception) {
        // No key in the APK means no bundle can ever be trusted. Run
        // signatures/keygen.py and rebuild.
        null
    }
}

/**
 * ECDSA P-256 verification, free of Android APIs so unit tests can exercise the
 * real code path. The signature format is DER, which is what Java expects and
 * what Python's `cryptography` emits — a mismatch there would only surface on a
 * device, so [BundleVerifierTest] pins it with a real backend signature.
 */
internal object Ecdsa {

    private const val ALGORITHM = "SHA256withECDSA"

    /** Strips PEM armour, leaving the base64 body. */
    fun pemBody(pem: String): String =
        pem.lineSequence()
            .filterNot { it.startsWith("-----") }
            .joinToString("")
            .trim()

    fun publicKeyFromDer(der: ByteArray): PublicKey? = try {
        KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(der))
    } catch (_: Exception) {
        null
    }

    fun verify(key: PublicKey, payload: ByteArray, signatureDer: ByteArray): Boolean = try {
        Signature.getInstance(ALGORITHM).run {
            initVerify(key)
            update(payload)
            verify(signatureDer)
        }
    } catch (_: Exception) {
        // Malformed signature, wrong curve, truncated body: all untrusted.
        false
    }
}
