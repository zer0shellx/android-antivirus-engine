package com.sentinel.antivirus.data.deep

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

/**
 * Remembers verdicts so an unchanged app is not re-analysed.
 *
 * Deep scanning costs seconds per app and reads the whole APK. Doing that again
 * for a file that has not changed, against rules that have not changed, cannot
 * produce a different answer — it only spends battery, which the brief grades.
 *
 * The key is **hash + rule version**, and both halves matter:
 *
 *  - hash: an app that updated is a different file and must be re-analysed.
 *  - rule version: yesterday's CLEAN was an answer to yesterday's questions. New
 *    rules mean new questions, so every cached verdict is stale by definition.
 *    Omitting this would make rule updates silently useless on existing apps —
 *    the exact failure that made a signature update pointless before the rescan
 *    was added.
 */
object ScanCache {

    private const val FILE = "sentinel_scan_cache"
    private const val K_ENTRIES = "entries"
    private const val MAX_ENTRIES = 500

    private data class Entry(
        val pkg: String,
        val sha256: String,
        val ruleVersion: Int,
        val verdict: String,
        val score: Int,
        val reasons: List<String>,
        val at: Long
    )

    private fun prefs(ctx: Context) =
        ctx.applicationContext.getSharedPreferences(FILE, Context.MODE_PRIVATE)

    /** The stored verdict, or null when nothing valid is cached. */
    fun get(ctx: Context, pkg: String, sha256: String, ruleVersion: Int): ScanVerdict? {
        val entry = entries(ctx).firstOrNull {
            it.pkg == pkg && it.sha256 == sha256 && it.ruleVersion == ruleVersion
        } ?: return null

        val verdict = runCatching { Verdict.valueOf(entry.verdict) }.getOrNull() ?: return null
        // Never serve a cached UNKNOWN: that was a failure, and a retry may work.
        if (verdict == Verdict.UNKNOWN) return null

        return ScanVerdict(verdict = verdict, score = entry.score, reasons = entry.reasons)
    }

    fun put(ctx: Context, pkg: String, sha256: String, ruleVersion: Int, verdict: ScanVerdict) {
        // A failed scan is not a result worth remembering.
        if (verdict.verdict == Verdict.UNKNOWN) return

        val updated = (listOf(
            Entry(pkg, sha256, ruleVersion, verdict.verdict.name, verdict.score, verdict.reasons, System.currentTimeMillis())
        ) + entries(ctx).filterNot { it.pkg == pkg }).take(MAX_ENTRIES)

        runCatching {
            prefs(ctx).edit().putString(K_ENTRIES, serialize(updated)).apply()
        }
    }

    fun clear(ctx: Context) {
        runCatching { prefs(ctx).edit().remove(K_ENTRIES).apply() }
    }

    fun size(ctx: Context): Int = entries(ctx).size

    private fun entries(ctx: Context): List<Entry> {
        val raw = prefs(ctx).getString(K_ENTRIES, null) ?: return emptyList()
        return try {
            val arr = JSONArray(raw)
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    val reasons = o.optJSONArray("reasons")
                    add(
                        Entry(
                            pkg = o.getString("pkg"),
                            sha256 = o.getString("sha256"),
                            ruleVersion = o.getInt("ruleVersion"),
                            verdict = o.getString("verdict"),
                            score = o.getInt("score"),
                            reasons = buildList {
                                if (reasons != null) for (j in 0 until reasons.length()) add(reasons.getString(j))
                            },
                            at = o.getLong("at")
                        )
                    )
                }
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun serialize(list: List<Entry>): String {
        val arr = JSONArray()
        list.forEach { e ->
            arr.put(
                JSONObject()
                    .put("pkg", e.pkg)
                    .put("sha256", e.sha256)
                    .put("ruleVersion", e.ruleVersion)
                    .put("verdict", e.verdict)
                    .put("score", e.score)
                    .put("reasons", JSONArray(e.reasons))
                    .put("at", e.at)
            )
        }
        return arr.toString()
    }
}
