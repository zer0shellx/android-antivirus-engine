package com.sentinel.antivirus.data

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Tamper-evidence for the scanner's own on-disk data.
 *
 * The signature and rule bundles are verified by the backend's signature when
 * they arrive over the network. But the *merged* result written to the app's
 * private storage carries no such signature — it cannot, since it is stitched
 * together from deltas — and a scanner that trusts a modified database is a
 * scanner an attacker can blind by deleting the one hash that names their
 * payload. This stamps each stored bundle with a keyed hash, so a change made
 * to the file after it was written is caught the next time it is loaded.
 *
 * The honest threat model: on a normal device the app's storage is already
 * private, so this defends mainly against corruption and casual tampering. On a
 * rooted device an attacker who can rewrite the file can also read the key, so
 * this is tamper-*evident*, not tamper-proof — the standard limit of any secret
 * an app must keep on the device it runs on. It is still worth having: a blinded
 * database that fails its integrity check falls back to the bundled one and logs
 * the event, rather than silently trusting whatever it was handed.
 *
 * HMAC-SHA256 rather than a plain hash so the check depends on a per-install key,
 * not just on the bytes anyone can recompute.
 */
object IntegrityGuard {

    private const val ALGORITHM = "HmacSHA256"

    /** A keyed hash of [content], hex-encoded. */
    fun tag(content: ByteArray, key: ByteArray): String {
        val mac = Mac.getInstance(ALGORITHM)
        mac.init(SecretKeySpec(key, ALGORITHM))
        return mac.doFinal(content).joinToString("") { "%02x".format(it) }
    }

    fun tag(content: String, key: ByteArray): String = tag(content.toByteArray(Charsets.UTF_8), key)

    /**
     * True when [expectedTag] is the tag of [content] under [key].
     *
     * Constant-time: a near-miss tag must not be distinguishable from a far one
     * by how long the comparison takes.
     */
    fun verify(content: ByteArray, expectedTag: String, key: ByteArray): Boolean {
        val actual = tag(content, key)
        return constantTimeEquals(actual, expectedTag)
    }

    fun verify(content: String, expectedTag: String, key: ByteArray): Boolean =
        verify(content.toByteArray(Charsets.UTF_8), expectedTag, key)

    private fun constantTimeEquals(a: String, b: String): Boolean {
        if (a.length != b.length) return false
        var diff = 0
        for (i in a.indices) diff = diff or (a[i].code xor b[i].code)
        return diff == 0
    }
}
