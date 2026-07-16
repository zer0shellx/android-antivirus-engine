package com.sentinel.antivirus.network

import android.util.Base64
import com.sentinel.antivirus.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import okhttp3.FormBody
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.util.concurrent.TimeUnit

/** Outcome of a VirusTotal lookup. */
sealed class VtResult {
    data class Report(
        val malicious: Int,
        val suspicious: Int,
        val harmless: Int,
        val undetected: Int,
        val timeout: Int,
        val vendors: List<Pair<String, String>>
    ) : VtResult() {
        val total: Int get() = malicious + suspicious + harmless + undetected + timeout
        val flagged: Boolean get() = malicious > 0 || suspicious > 0
    }

    /** Hash/URL is not known to VirusTotal yet. */
    data object NotFound : VtResult()

    data class Error(val message: String) : VtResult()
}

/**
 * Minimal VirusTotal API v3 client.
 *
 *  - [fileReport] looks a SHA-256 signature up against the aggregated engines.
 *  - [scanUrl] resolves an existing URL report, or submits the URL and polls
 *    the resulting analysis until it completes.
 *
 * The free API key allows ~4 requests/minute, so callers should throttle bulk
 * scans and cache results.
 */
object VirusTotal {

    private const val BASE = "https://www.virustotal.com/api/v3/"

    private val client: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(20, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .build()

    private val apiKey: String get() = BuildConfig.VIRUSTOTAL_API_KEY

    val hasKey: Boolean get() = apiKey.isNotBlank()

    private fun get(path: String): Request =
        Request.Builder().url(BASE + path)
            .header("x-apikey", apiKey)
            .header("Accept", "application/json")
            .get()
            .build()

    /** Look up a file signature (SHA-256) against VirusTotal. */
    suspend fun fileReport(sha256: String): VtResult = withContext(Dispatchers.IO) {
        if (!hasKey) return@withContext VtResult.Error("No API key configured")
        try {
            client.newCall(get("files/$sha256")).execute().use { resp ->
                when (resp.code) {
                    200 -> parseReport(resp.body?.string().orEmpty())
                    404 -> VtResult.NotFound
                    401 -> VtResult.Error("Invalid API key")
                    429 -> VtResult.Error("Rate limit reached")
                    else -> VtResult.Error("HTTP ${resp.code}")
                }
            }
        } catch (e: Exception) {
            VtResult.Error(e.message ?: "Network error")
        }
    }

    /** Resolve an existing URL report, or submit + poll a fresh analysis. */
    suspend fun scanUrl(url: String): VtResult = withContext(Dispatchers.IO) {
        if (!hasKey) return@withContext VtResult.Error("No API key configured")
        try {
            val id = Base64.encodeToString(
                url.toByteArray(),
                Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP
            )

            // 1) Already-known URL report?
            client.newCall(get("urls/$id")).execute().use { r ->
                if (r.code == 200) return@withContext parseReport(r.body?.string().orEmpty())
                if (r.code == 401) return@withContext VtResult.Error("Invalid API key")
            }

            // 2) Submit the URL for analysis.
            val submit = Request.Builder().url(BASE + "urls")
                .header("x-apikey", apiKey)
                .header("Accept", "application/json")
                .post(FormBody.Builder().add("url", url).build())
                .build()
            val analysisId = client.newCall(submit).execute().use { r ->
                if (r.code !in 200..299) return@withContext VtResult.Error("Submit failed (HTTP ${r.code})")
                JSONObject(r.body?.string().orEmpty())
                    .optJSONObject("data")?.optString("id").orEmpty()
            }
            if (analysisId.isBlank()) return@withContext VtResult.Error("No analysis id")

            // 3) Poll the analysis until it completes.
            repeat(8) {
                delay(3000)
                client.newCall(get("analyses/$analysisId")).execute().use { r ->
                    if (r.code == 200) {
                        val attr = JSONObject(r.body?.string().orEmpty())
                            .optJSONObject("data")?.optJSONObject("attributes")
                        if (attr != null && attr.optString("status") == "completed") {
                            return@withContext buildFromStats(
                                attr.optJSONObject("stats"),
                                attr.optJSONObject("results")
                            )
                        }
                    }
                }
            }
            VtResult.Error("Analysis timed out")
        } catch (e: Exception) {
            VtResult.Error(e.message ?: "Network error")
        }
    }

    private fun parseReport(body: String): VtResult {
        val attr = JSONObject(body).optJSONObject("data")?.optJSONObject("attributes")
            ?: return VtResult.Error("Malformed response")
        return buildFromStats(
            attr.optJSONObject("last_analysis_stats"),
            attr.optJSONObject("last_analysis_results")
        )
    }

    private fun buildFromStats(stats: JSONObject?, results: JSONObject?): VtResult {
        if (stats == null) return VtResult.Error("No analysis stats")
        val vendors = mutableListOf<Pair<String, String>>()
        if (results != null) {
            val keys = results.keys()
            while (keys.hasNext()) {
                val engine = keys.next()
                val o = results.optJSONObject(engine) ?: continue
                val category = o.optString("category")
                if (category == "malicious" || category == "suspicious") {
                    val label = o.optString("result").ifBlank { category }
                    vendors.add(engine to label)
                }
            }
        }
        return VtResult.Report(
            malicious = stats.optInt("malicious"),
            suspicious = stats.optInt("suspicious"),
            harmless = stats.optInt("harmless"),
            undetected = stats.optInt("undetected"),
            timeout = stats.optInt("timeout"),
            vendors = vendors.sortedBy { it.first }.take(12)
        )
    }
}
