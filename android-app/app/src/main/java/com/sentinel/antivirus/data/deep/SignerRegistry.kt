package com.sentinel.antivirus.data.deep

import android.content.Context
import org.json.JSONObject

/**
 * Remembers which certificate signed each package, so a change can be noticed.
 *
 * An app's signer is supposed to be permanent. Android itself refuses to install
 * an update signed by a different key — so if a package we have seen before now
 * carries a different fingerprint, the app did not update: it was **uninstalled
 * and replaced**. That is what a trojanised "update" of a real app looks like
 * when it arrives from outside a store.
 *
 * This is the one signal that needs memory rather than inspection: no amount of
 * looking at a single APK reveals that it used to be signed by someone else.
 */
object SignerRegistry {

    private const val FILE = "sentinel_signers"
    private const val MAX_ENTRIES = 800

    private fun prefs(ctx: Context) =
        ctx.applicationContext.getSharedPreferences(FILE, Context.MODE_PRIVATE)

    /**
     * The fingerprint previously recorded for [pkg], or null if we have never
     * seen it — which is not suspicious, only unknown.
     */
    fun known(ctx: Context, pkg: String): String? =
        runCatching { entries(ctx).optString(pkg).takeIf { it.isNotEmpty() } }.getOrNull()

    /**
     * True when [fingerprint] differs from what we recorded earlier.
     *
     * A first sighting returns false: we cannot call something a change when we
     * have no baseline, and treating every new app as a signer change would make
     * the signal useless on the first scan of a device.
     */
    fun hasChanged(ctx: Context, pkg: String, fingerprint: String?): Boolean {
        if (fingerprint.isNullOrEmpty()) return false
        val previous = known(ctx, pkg) ?: return false
        return !previous.equals(fingerprint, ignoreCase = true)
    }

    /** Record the current signer. Call after evaluating, never before. */
    fun remember(ctx: Context, pkg: String, fingerprint: String?) {
        if (fingerprint.isNullOrEmpty()) return
        runCatching {
            val json = entries(ctx)
            // Bound the file. Dropping the oldest is fine: a package we have not
            // seen in 800 installs is one whose baseline no longer means much.
            if (json.length() >= MAX_ENTRIES && !json.has(pkg)) {
                json.keys().asSequence().firstOrNull()?.let(json::remove)
            }
            json.put(pkg, fingerprint)
            prefs(ctx).edit().putString("map", json.toString()).apply()
        }
    }

    fun forget(ctx: Context, pkg: String) {
        runCatching {
            val json = entries(ctx)
            json.remove(pkg)
            prefs(ctx).edit().putString("map", json.toString()).apply()
        }
    }

    fun size(ctx: Context): Int = runCatching { entries(ctx).length() }.getOrDefault(0)

    private fun entries(ctx: Context): JSONObject {
        val raw = prefs(ctx).getString("map", null) ?: return JSONObject()
        return runCatching { JSONObject(raw) }.getOrDefault(JSONObject())
    }
}
