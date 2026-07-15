package com.sentinel.antivirus.data

import android.content.Context
import com.sentinel.antivirus.core.Prefs
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/** A signature bundle fetched from the backend, kept with its raw JSON for persistence. */
data class FetchedBundle(val version: Int, val entries: List<Signature>, val rawJson: String)

/**
 * Outcome of a signature sync. [Rejected] is deliberately distinct from
 * [Unreachable]: a failed signature check may mean someone is tampering with
 * the connection, and reporting that as a network blip would hide an attack
 * from the user.
 */
sealed interface SyncResult {
    data class Success(val bundle: FetchedBundle) : SyncResult
    data object Unreachable : SyncResult
    data object Rejected : SyncResult
}

/**
 * Minimal client for the AVEngine FastAPI backend (`backend/`), speaking its
 * exact schemas: `GET /signatures` returns {version, signatures[]} and
 * `POST /telemetry` accepts a DetectionIn. Dependency-free by design —
 * HttpURLConnection + org.json only. All calls are blocking; run them on a
 * background thread. Failures are returned, never thrown, so the app works
 * offline.
 */
object Backend {

    private const val TIMEOUT_MS = 5000
    private const val SIGNATURE_HEADER = "X-Signature"

    /**
     * Fetch the current bundle, rejecting it unless the backend's signature
     * checks out against the public key in the APK. See [BundleVerifier].
     */
    fun fetchSignatures(ctx: Context): SyncResult {
        val (body, signatureB64) = try {
            val conn = open("GET", "${Prefs.backendUrl}/signatures")
            // Read the exact bytes on the wire: those are what was signed, and
            // decoding to a String first would risk verifying something else.
            val bytes = conn.inputStream.use { it.readBytes() }
            val header = conn.getHeaderField(SIGNATURE_HEADER)
            conn.disconnect()
            bytes to header
        } catch (_: Exception) {
            return SyncResult.Unreachable
        }

        if (!BundleVerifier.verify(ctx, body, signatureB64)) return SyncResult.Rejected

        val bundle = parse(body.toString(Charsets.UTF_8)) ?: return SyncResult.Unreachable
        return SyncResult.Success(bundle)
    }

    private fun parse(body: String): FetchedBundle? = try {
        val root = JSONObject(body)
        val list = root.getJSONArray("signatures")
        val entries = buildList {
            for (i in 0 until list.length()) {
                val s = list.getJSONObject(i)
                add(
                    Signature(
                        md5 = s.getString("md5").lowercase(),
                        sha256 = s.getString("sha256").lowercase(),
                        name = s.getString("name"),
                        category = s.getString("category"),
                        severity = s.getString("severity")
                    )
                )
            }
        }
        if (entries.isEmpty()) null else FetchedBundle(root.getInt("version"), entries, body)
    } catch (_: Exception) {
        null
    }

    /**
     * Report one detection (schema: DetectionIn). Returns whether the backend
     * accepted it; failures are swallowed so scans never break offline.
     */
    fun reportDetection(
        sha256: String,
        md5: String?,
        fileName: String?,
        match: SigMatch,
        verdict: String = "flagged"
    ): Boolean = try {
        val payload = JSONObject()
            .put("device_id", Prefs.deviceId)
            .put("sha256", sha256)
            .put("md5", md5 ?: JSONObject.NULL)
            .put("file_name", fileName ?: JSONObject.NULL)
            .put("matched_hash_type", match.matchedHashType)
            .put("name", match.name)
            .put("category", match.category)
            .put("severity", match.severity)
            .put("verdict", verdict)

        val conn = open("POST", "${Prefs.backendUrl}/telemetry")
        conn.doOutput = true
        conn.setRequestProperty("Content-Type", "application/json")
        conn.outputStream.bufferedWriter().use { it.write(payload.toString()) }
        val ok = conn.responseCode in 200..299
        conn.disconnect()
        ok
    } catch (_: Exception) {
        false
    }

    private fun open(method: String, url: String): HttpURLConnection =
        (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = TIMEOUT_MS
            readTimeout = TIMEOUT_MS
        }
}
