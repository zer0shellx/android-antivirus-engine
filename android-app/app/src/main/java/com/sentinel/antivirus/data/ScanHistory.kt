package com.sentinel.antivirus.data

import android.content.Context
import com.sentinel.antivirus.data.deep.ScanDepth
import com.sentinel.antivirus.data.deep.ScanOutcome
import com.sentinel.antivirus.data.deep.Verdict
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

enum class ScanTrigger {
    FULL_DEVICE,
    PACKAGE_INSTALLED,
    PACKAGE_UPDATED
}

/** One durable, explainable result from the unified installed-app pipeline. */
data class ScanHistoryRecord(
    val packageName: String,
    val appName: String,
    val appVersion: String,
    val trigger: ScanTrigger,
    val verdict: Verdict,
    val score: Int,
    val depth: ScanDepth,
    val md5: String?,
    val sha256: String?,
    val reasons: List<String>,
    val ruleIds: List<String>,
    val scannedAt: Long,
    val durationMs: Long
)

/**
 * Local scan history and finding de-duplication.
 *
 * Identical bytes with the same verdict and rules are one finding, even if a
 * user runs several full scans. A changed APK, changed verdict, or changed rule
 * set creates a new record and may be reported again.
 */
object ScanHistory {
    private const val FILE_NAME = "scan_history.json"
    private const val MAX_RECORDS = 500

    @Synchronized
    fun record(ctx: Context, app: AppInfo, outcome: ScanOutcome, trigger: ScanTrigger): Boolean {
        val records = load(ctx).toMutableList()
        val ruleIds = outcome.verdict.hits.map { it.rule.id }
        val duplicate = records.any {
            it.packageName == app.pkg &&
                it.appVersion == app.ver &&
                it.sha256 == outcome.sha256 &&
                it.verdict == outcome.verdict.verdict &&
                it.score == outcome.verdict.score &&
                it.ruleIds == ruleIds
        }
        if (duplicate) return false

        records.add(
            0,
            ScanHistoryRecord(
                packageName = app.pkg,
                appName = app.name,
                appVersion = app.ver,
                trigger = trigger,
                verdict = outcome.verdict.verdict,
                score = outcome.verdict.score,
                depth = outcome.depth,
                md5 = outcome.md5,
                sha256 = outcome.sha256,
                reasons = outcome.verdict.reasons,
                ruleIds = ruleIds,
                scannedAt = System.currentTimeMillis(),
                durationMs = outcome.durationMs
            )
        )
        // A storage failure must not turn an otherwise valid malware verdict
        // into UNKNOWN. Notification and response still proceed.
        runCatching { save(ctx, records.take(MAX_RECORDS)) }
        return true
    }

    @Synchronized
    fun all(ctx: Context): List<ScanHistoryRecord> = load(ctx)

    private fun load(ctx: Context): List<ScanHistoryRecord> {
        val file = File(ctx.applicationContext.filesDir, FILE_NAME)
        if (!file.exists()) return emptyList()
        return runCatching {
            val array = JSONArray(file.readText())
            buildList {
                for (i in 0 until array.length()) {
                    val item = array.getJSONObject(i)
                    add(
                        ScanHistoryRecord(
                            packageName = item.getString("packageName"),
                            appName = item.getString("appName"),
                            appVersion = item.optString("appVersion", "?"),
                            trigger = ScanTrigger.valueOf(item.getString("trigger")),
                            verdict = Verdict.valueOf(item.getString("verdict")),
                            score = item.getInt("score"),
                            depth = ScanDepth.valueOf(item.getString("depth")),
                            md5 = item.optString("md5").takeIf { it.isNotBlank() },
                            sha256 = item.optString("sha256").takeIf { it.isNotBlank() },
                            reasons = strings(item.optJSONArray("reasons")),
                            ruleIds = strings(item.optJSONArray("ruleIds")),
                            scannedAt = item.getLong("scannedAt"),
                            durationMs = item.optLong("durationMs", 0L)
                        )
                    )
                }
            }
        }.getOrDefault(emptyList())
    }

    private fun save(ctx: Context, records: List<ScanHistoryRecord>) {
        val array = JSONArray()
        records.forEach { record ->
            array.put(
                JSONObject()
                    .put("packageName", record.packageName)
                    .put("appName", record.appName)
                    .put("appVersion", record.appVersion)
                    .put("trigger", record.trigger.name)
                    .put("verdict", record.verdict.name)
                    .put("score", record.score)
                    .put("depth", record.depth.name)
                    .put("md5", record.md5 ?: "")
                    .put("sha256", record.sha256 ?: "")
                    .put("reasons", JSONArray(record.reasons))
                    .put("ruleIds", JSONArray(record.ruleIds))
                    .put("scannedAt", record.scannedAt)
                    .put("durationMs", record.durationMs)
            )
        }
        File(ctx.applicationContext.filesDir, FILE_NAME).writeText(array.toString())
    }

    private fun strings(array: JSONArray?): List<String> {
        if (array == null) return emptyList()
        return buildList { for (i in 0 until array.length()) add(array.getString(i)) }
    }
}
