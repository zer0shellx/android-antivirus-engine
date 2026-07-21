package com.sentinel.antivirus.network

import android.util.Base64
import com.sentinel.antivirus.BuildConfig
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

/** Outcome of a VirusTotal URL lookup. */
sealed class UrlVerdict {
    data class Report(
        val malicious: Int,
        val suspicious: Int,
        val harmless: Int,
        val undetected: Int
    ) : UrlVerdict() {
        val total: Int get() = malicious + suspicious + harmless + undetected
        val flagged: Int get() = malicious + suspicious
    }

    data object NotFound : UrlVerdict()
    data class Error(val message: String) : UrlVerdict()
}

/**
 * Checks a URL against VirusTotal API v3. Dependency-light on purpose
 * (HttpURLConnection + org.json), matching the rest of this app's networking.
 *
 * Flow: the URL id is the base64url of the URL. GET /urls/{id} returns an
 * existing report; on 404 we POST /urls to queue a fresh analysis and poll
 * /analyses/{id} until it completes. All calls block, so run [scan] off the main
 * thread. The key comes from BuildConfig (local.properties), never hard-coded.
 */
object VirusTotalUrl {

    private const val BASE = "https://www.virustotal.com/api/v3/"
    private val apiKey: String get() = BuildConfig.VIRUSTOTAL_API_KEY
    val hasKey: Boolean get() = apiKey.isNotBlank()

    fun scan(rawUrl: String): UrlVerdict {
        if (!hasKey) return UrlVerdict.Error("No VirusTotal API key set")
        val url = rawUrl.trim()
        return try {
            val id = Base64.encodeToString(
                url.toByteArray(),
                Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP
            )

            // 1) Already-analysed URL?
            val existing = request("GET", "urls/$id", null)
            when (existing.code) {
                200 -> return parseReport(existing.body)
                401 -> return UrlVerdict.Error("Invalid API key")
                429 -> return UrlVerdict.Error("Rate limit reached")
            }

            // 2) Unknown URL — submit it for analysis.
            val submit = request("POST", "urls", "url=" + URLEncoder.encode(url, "UTF-8"))
            if (submit.code !in 200..299) return UrlVerdict.Error("Submit failed (HTTP ${submit.code})")
            val analysisId = JSONObject(submit.body).optJSONObject("data")?.optString("id").orEmpty()
            if (analysisId.isBlank()) return UrlVerdict.Error("No analysis id returned")

            // 3) Poll until the analysis completes.
            repeat(10) {
                Thread.sleep(3000)
                val a = request("GET", "analyses/$analysisId", null)
                if (a.code == 200) {
                    val attr = JSONObject(a.body).optJSONObject("data")?.optJSONObject("attributes")
                    if (attr != null && attr.optString("status") == "completed") {
                        return statsToVerdict(attr.optJSONObject("stats"))
                    }
                }
            }
            UrlVerdict.Error("Analysis timed out")
        } catch (e: Exception) {
            UrlVerdict.Error(e.message ?: "Network error")
        }
    }

    private data class Resp(val code: Int, val body: String)

    private fun request(method: String, path: String, formBody: String?): Resp {
        val conn = (URL(BASE + path).openConnection() as HttpURLConnection).apply {
            requestMethod = method
            setRequestProperty("x-apikey", apiKey)
            setRequestProperty("Accept", "application/json")
            connectTimeout = 15000
            readTimeout = 20000
            if (formBody != null) {
                doOutput = true
                setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
            }
        }
        if (formBody != null) conn.outputStream.use { it.write(formBody.toByteArray()) }
        val code = conn.responseCode
        val stream = if (code in 200..299) conn.inputStream else conn.errorStream
        val body = stream?.bufferedReader()?.use { it.readText() } ?: ""
        conn.disconnect()
        return Resp(code, body)
    }

    private fun parseReport(body: String): UrlVerdict {
        val attr = JSONObject(body).optJSONObject("data")?.optJSONObject("attributes")
            ?: return UrlVerdict.Error("Malformed response")
        return statsToVerdict(attr.optJSONObject("last_analysis_stats"))
    }

    private fun statsToVerdict(stats: JSONObject?): UrlVerdict {
        if (stats == null) return UrlVerdict.Error("No analysis stats")
        return UrlVerdict.Report(
            malicious = stats.optInt("malicious"),
            suspicious = stats.optInt("suspicious"),
            harmless = stats.optInt("harmless"),
            undetected = stats.optInt("undetected")
        )
    }
}
