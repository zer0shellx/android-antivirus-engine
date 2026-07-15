package com.sentinel.antivirus.data

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

/** One entry in the real-time protection feed. */
data class ProtectionEvent(
    val title: String,
    val detail: String,
    val danger: Boolean,
    val at: Long
)

/**
 * Persistent record of what real-time protection has seen: how many installs it
 * has vetted, how many turned out to be threats, and a rolling feed of recent
 * events. Written by [PackageInstallReceiver], read by the Protection screen.
 *
 * Note the vocabulary: installs are **vetted** and threats are **detected** —
 * never "blocked". Detection happens after the install completes, so nothing is
 * ever prevented; see [PackageInstallReceiver].
 */
object ProtectionLog {

    private const val FILE = "sentinel_protection_log"
    private const val K_VETTED = "vetted"

    /** Storage key kept as "blocked" for continuity with logs already on device. */
    private const val K_THREATS = "blocked"
    private const val K_EVENTS = "events"
    private const val MAX_EVENTS = 25

    private lateinit var sp: android.content.SharedPreferences

    fun init(ctx: Context) {
        if (!::sp.isInitialized) {
            sp = ctx.applicationContext.getSharedPreferences(FILE, Context.MODE_PRIVATE)
        }
    }

    val vetted: Int get() = sp.getInt(K_VETTED, 0)

    /** Installs that matched a signature. Detected, not prevented. */
    val threats: Int get() = sp.getInt(K_THREATS, 0)

    fun record(event: ProtectionEvent, threat: Boolean) {
        val events = (listOf(event) + events()).take(MAX_EVENTS)
        sp.edit()
            .putInt(K_VETTED, vetted + 1)
            .putInt(K_THREATS, threats + if (threat) 1 else 0)
            .putString(K_EVENTS, serialize(events))
            .apply()
    }

    fun events(): List<ProtectionEvent> {
        val raw = sp.getString(K_EVENTS, null) ?: return emptyList()
        return try {
            val arr = JSONArray(raw)
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    add(ProtectionEvent(o.getString("title"), o.getString("detail"), o.getBoolean("danger"), o.getLong("at")))
                }
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun serialize(events: List<ProtectionEvent>): String {
        val arr = JSONArray()
        events.forEach { e ->
            arr.put(
                JSONObject()
                    .put("title", e.title)
                    .put("detail", e.detail)
                    .put("danger", e.danger)
                    .put("at", e.at)
            )
        }
        return arr.toString()
    }
}
