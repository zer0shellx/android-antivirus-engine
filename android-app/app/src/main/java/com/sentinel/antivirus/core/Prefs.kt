package com.sentinel.antivirus.core

import android.content.Context
import android.content.SharedPreferences
import java.security.MessageDigest

/**
 * Small persistent store for the passcode lock and the on/off state of the
 * protection service and floating shield. The passcode is stored only as a
 * salted SHA-256 hash — never in clear text.
 */
object Prefs {
    private const val FILE = "sentinel_prefs"
    private const val K_PASS = "passcode_hash"
    private const val K_PROTECTION = "protection_on"
    private const val K_SHIELD = "shield_on"
    private const val K_VPN = "vpn_firewall_on"
    private const val K_DEVICE_ID = "device_id"
    private const val K_INTEGRITY_KEY = "integrity_key"
    private const val K_BACKEND_URL = "backend_url"
    private const val K_LAST_SYNC = "last_signature_sync"
    private const val K_THRESHOLD = "risk_threshold"
    private const val K_IGNORED = "ignored_apps"
    private const val SALT = "sentinel::v1"

    /** Emulator loopback to a dev backend on the host machine. */
    private const val DEFAULT_BACKEND = "http://10.0.2.2:8000"

    private lateinit var sp: SharedPreferences

    fun init(ctx: Context) {
        if (!::sp.isInitialized) {
            sp = ctx.applicationContext.getSharedPreferences(FILE, Context.MODE_PRIVATE)
        }
    }

    private fun hash(raw: String): String {
        val md = MessageDigest.getInstance("SHA-256")
        return md.digest((SALT + raw).toByteArray()).joinToString("") { "%02x".format(it) }
    }

    // ---- passcode ----
    fun hasPasscode(): Boolean = sp.contains(K_PASS)
    fun setPasscode(raw: String) = sp.edit().putString(K_PASS, hash(raw)).apply()
    fun checkPasscode(raw: String): Boolean = sp.getString(K_PASS, null) == hash(raw)
    fun clearPasscode() = sp.edit().remove(K_PASS).apply()

    // ---- feature state ----
    var protectionOn: Boolean
        get() = sp.getBoolean(K_PROTECTION, true)
        set(v) = sp.edit().putBoolean(K_PROTECTION, v).apply()

    var shieldOn: Boolean
        get() = sp.getBoolean(K_SHIELD, false)
        set(v) = sp.edit().putBoolean(K_SHIELD, v).apply()

    /** On/off state of the local VPN network firewall (DNS-block). */
    var vpnOn: Boolean
        get() = sp.getBoolean(K_VPN, false)
        set(v) = sp.edit().putBoolean(K_VPN, v).apply()

    // ---- backend ----

    /** Stable anonymous device identifier for telemetry; generated once. */
    val deviceId: String
        get() = sp.getString(K_DEVICE_ID, null) ?: java.util.UUID.randomUUID().toString().also {
            sp.edit().putString(K_DEVICE_ID, it).apply()
        }

    /**
     * Per-install key for tamper-checking the local databases. Generated once
     * from a secure RNG and kept in this app's private preferences.
     */
    val integrityKey: ByteArray
        get() {
            sp.getString(K_INTEGRITY_KEY, null)?.let {
                return android.util.Base64.decode(it, android.util.Base64.NO_WRAP)
            }
            val key = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
            sp.edit().putString(
                K_INTEGRITY_KEY, android.util.Base64.encodeToString(key, android.util.Base64.NO_WRAP)
            ).apply()
            return key
        }

    var backendUrl: String
        get() = sp.getString(K_BACKEND_URL, DEFAULT_BACKEND) ?: DEFAULT_BACKEND
        set(v) = sp.edit().putString(K_BACKEND_URL, v.trimEnd('/')).apply()

    /** Epoch millis of the last successful signature sync; 0 = never. */
    var lastSignatureSync: Long
        get() = sp.getLong(K_LAST_SYNC, 0L)
        set(v) = sp.edit().putLong(K_LAST_SYNC, v).apply()

    // ---- remediation ----

    /** Risk score at/above which an app is treated as high-risk. */
    var riskThreshold: Int
        get() = sp.getInt(K_THRESHOLD, 70)
        set(v) = sp.edit().putInt(K_THRESHOLD, v.coerceIn(30, 95)).apply()

    private fun ignoredSet(): MutableSet<String> =
        sp.getStringSet(K_IGNORED, emptySet())!!.toMutableSet()

    fun isIgnored(appId: String): Boolean = ignoredSet().contains(appId)

    fun setIgnored(appId: String, ignored: Boolean) {
        val set = ignoredSet()
        if (ignored) set.add(appId) else set.remove(appId)
        sp.edit().putStringSet(K_IGNORED, set).apply()
    }
}
