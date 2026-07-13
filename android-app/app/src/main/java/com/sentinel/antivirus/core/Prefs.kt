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
    private const val SALT = "sentinel::v1"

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
}
