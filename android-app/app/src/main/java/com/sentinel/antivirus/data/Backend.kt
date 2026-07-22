package com.sentinel.antivirus.data

import android.content.Context
import com.sentinel.antivirus.core.Prefs
import com.sentinel.antivirus.data.deep.ReputationEvidence
import com.sentinel.antivirus.data.deep.ScanOutcome
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * A signature update from the backend.
 *
 * [full] means [added] is the entire database and replaces what we hold;
 * otherwise it is a delta to merge — apply [removed] then [added].
 */
data class SignatureUpdate(
    val version: Int,
    val added: List<Signature>,
    val removed: List<String>,
    val full: Boolean
) {
    val isEmpty: Boolean get() = added.isEmpty() && removed.isEmpty()
}

/**
 * Outcome of a signature sync. [Rejected] is deliberately distinct from
 * [Unreachable]: a failed signature check may mean someone is tampering with
 * the connection, and reporting that as a network blip would hide an attack
 * from the user.
 */
sealed interface SyncResult {
    data class Success(val update: SignatureUpdate) : SyncResult
    data object Unreachable : SyncResult
    data object Rejected : SyncResult
}

/**
 * Outcome of a heuristic rule sync.
 *
 * [Rejected] is deliberately distinct from [Unreachable]: being offline is
 * ordinary, while a response that fails verification means something is
 * tampering with the connection, and the two must not be reported as the same
 * thing to the user or retried on the same schedule.
 */
sealed interface HeuristicSyncResult {
    /** The verified bundle body, still unparsed. */
    data class Success(val body: String) : HeuristicSyncResult
    data object Unreachable : HeuristicSyncResult
    data object Rejected : HeuristicSyncResult
}

sealed interface NetworkBlocklistSyncResult {
    data class Success(val body: String) : NetworkBlocklistSyncResult
    data object Unreachable : NetworkBlocklistSyncResult
    data object Rejected : NetworkBlocklistSyncResult
}

/** Exact-URL reputation returned by the backend's Google Safe Browsing proxy. */
data class UrlReputation(
    val checked: Boolean = false,
    val malicious: Boolean = false,
    val threatTypes: List<String> = emptyList(),
    val reason: String = "unavailable"
)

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

    /** Loopback hosts the debug network-security config exempts from HTTPS. */
    private val DEV_HOSTS = setOf("10.0.2.2", "localhost", "127.0.0.1")

    /**
     * True when the platform will refuse [url] for being plaintext.
     *
     * Mirrors `res/xml/network_security_config.xml`. Without this the app would
     * just report "backend unreachable" and the user would have no idea the
     * connection was blocked on purpose.
     */
    fun isCleartextBlocked(url: String): Boolean {
        val trimmed = url.trim().lowercase()
        if (!trimmed.startsWith("http://")) return false
        val host = trimmed.removePrefix("http://").substringBefore('/').substringBefore(':')
        return host !in DEV_HOSTS
    }

    /**
     * Fetch signature changes since [sinceVersion], rejecting the response
     * unless the backend's signature checks out against the public key in the
     * APK. See [BundleVerifier].
     *
     * Asks for a delta rather than the whole database: re-downloading ~2.5 MB
     * to learn about a handful of new hashes is what the brief's "incremental
     * update" exists to avoid. The backend still answers with a full bundle
     * when it cannot compute a delta, and says so via `mode`.
     */
    fun fetchSignatures(ctx: Context, sinceVersion: Int): SyncResult {
        val (body, signatureB64) = try {
            val conn = open("GET", "${Prefs.backendUrl}/signatures?since=$sinceVersion")
            // Read the exact bytes on the wire: those are what was signed, and
            // decoding to a String first would risk verifying something else.
            val bytes = conn.inputStream.use { it.readBytes() }
            val header = conn.getHeaderField(SIGNATURE_HEADER)
            conn.disconnect()
            bytes to header
        } catch (_: Exception) {
            return SyncResult.Unreachable
        }

        // A forged delta is as dangerous as a forged bundle: dropping one hash
        // is enough to blind the scanner to it. Verify before parsing.
        if (!BundleVerifier.verify(ctx, body, signatureB64)) return SyncResult.Rejected

        val update = parse(body.toString(Charsets.UTF_8)) ?: return SyncResult.Unreachable
        return SyncResult.Success(update)
    }

    /**
     * Fetch the heuristic rule bundle, rejecting anything the backend did not
     * sign — the same guarantee, and the same key, as [fetchSignatures].
     *
     * Rules decide what counts as malicious, so an unsigned rule channel is a
     * way to switch the scanner off from the network: hand it a bundle that
     * scores everything zero and every scan comes back clean, with the UI still
     * cheerfully reporting the device protected.
     *
     * Returned raw. Verification is this layer's job; deciding whether the
     * bundle is *newer* belongs to the thing that owns the current version.
     */
    fun fetchHeuristics(ctx: Context): HeuristicSyncResult {
        val (body, signatureB64) = try {
            val conn = open("GET", "${Prefs.backendUrl}/heuristics")
            val bytes = conn.inputStream.use { it.readBytes() }
            val header = conn.getHeaderField(SIGNATURE_HEADER)
            conn.disconnect()
            bytes to header
        } catch (_: Exception) {
            return HeuristicSyncResult.Unreachable
        }

        if (!BundleVerifier.verify(ctx, body, signatureB64)) {
            return HeuristicSyncResult.Rejected
        }
        return HeuristicSyncResult.Success(body.toString(Charsets.UTF_8))
    }

    /** Fetch and authenticate the DNS firewall's domain/IP intelligence bundle. */
    fun fetchNetworkBlocklist(ctx: Context): NetworkBlocklistSyncResult {
        val (body, signatureB64) = try {
            val conn = open("GET", "${Prefs.backendUrl}/network/blocklist")
            if (conn.responseCode !in 200..299) {
                conn.disconnect()
                return NetworkBlocklistSyncResult.Unreachable
            }
            val bytes = conn.inputStream.use { it.readBytes() }
            val header = conn.getHeaderField(SIGNATURE_HEADER)
            conn.disconnect()
            bytes to header
        } catch (_: Exception) {
            return NetworkBlocklistSyncResult.Unreachable
        }

        if (!BundleVerifier.verify(ctx, body, signatureB64)) {
            return NetworkBlocklistSyncResult.Rejected
        }
        return NetworkBlocklistSyncResult.Success(body.toString(Charsets.UTF_8))
    }

    /** Handles both shapes: {version, signatures[]} and {version, mode, added[], removed[]}. */
    private fun parse(body: String): SignatureUpdate? = try {
        val root = JSONObject(body)
        val version = root.getInt("version")

        if (root.has("signatures")) {
            // Full bundle (no `since` was sent, or an older backend).
            val entries = signatures(root.getJSONArray("signatures"))
            if (entries.isEmpty()) null
            else SignatureUpdate(version, entries, emptyList(), full = true)
        } else {
            val full = root.optString("mode") == "full"
            val added = signatures(root.getJSONArray("added"))
            val removedArr = root.getJSONArray("removed")
            val removed = buildList {
                for (i in 0 until removedArr.length()) add(removedArr.getString(i).lowercase())
            }
            // A full response with nothing in it would wipe the database.
            if (full && added.isEmpty()) null
            else SignatureUpdate(version, added, removed, full)
        }
    } catch (_: Exception) {
        null
    }

    private fun signatures(list: org.json.JSONArray): List<Signature> = buildList {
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
    ): Boolean {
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

        return postTelemetry(payload)
    }

    /** Report a signature or heuristic verdict without mislabelling heuristics as hash matches. */
    fun reportAnalysis(app: AppInfo, outcome: ScanOutcome, severity: String): Boolean {
        val signature = outcome.verdict.signature
        val strongestRule = outcome.verdict.hits.firstOrNull()?.rule
        val payload = JSONObject()
            .put("device_id", Prefs.deviceId)
            .put("sha256", outcome.sha256 ?: return false)
            .put("md5", outcome.md5 ?: JSONObject.NULL)
            .put("file_name", app.pkg)
            .put("matched_hash_type", signature?.matchedHashType ?: "none")
            .put("detection_method", if (signature != null) "signature" else "heuristic")
            .put("name", signature?.name ?: strongestRule?.name ?: "Heuristic finding")
            .put("category", signature?.category ?: strongestRule?.category ?: "heuristic")
            .put("severity", signature?.severity ?: strongestRule?.severity ?: severity)
            .put("score", outcome.verdict.score)
            .put("reasons", JSONArray(outcome.verdict.reasons.take(20)))
            .put("verdict", "flagged")

        return postTelemetry(payload)
    }

    /**
     * Ask the backend for third-party reputation on a file hash.
     *
     * The hash is the entire request. The file never leaves the device and
     * nothing identifying the user or device is sent — a SHA-256 the backend
     * most likely already knows about is the whole of what it learns.
     *
     * Returns an unchecked result on any failure. A reputation lookup only ever
     * *adds* detection; when it cannot run, the scan falls back to local
     * analysis exactly as if the device were offline, so failing quietly here is
     * correct rather than lossy.
     */
    fun fetchReputation(sha256: String): ReputationEvidence {
        val body = try {
            val conn = open("GET", "${Prefs.backendUrl}/reputation?sha256=$sha256")
            if (conn.responseCode !in 200..299) { conn.disconnect(); return ReputationEvidence.NONE }
            val text = conn.inputStream.use { it.readBytes() }.toString(Charsets.UTF_8)
            conn.disconnect()
            text
        } catch (_: Exception) {
            return ReputationEvidence.NONE
        }

        return try {
            val o = JSONObject(body)
            if (!o.optBoolean("checked", false)) ReputationEvidence.NONE
            else ReputationEvidence(
                checked = true,
                malicious = o.optInt("malicious", 0),
                suspicious = o.optInt("suspicious", 0),
                harmless = o.optInt("harmless", 0),
                undetected = o.optInt("undetected", 0)
            )
        } catch (_: Exception) {
            ReputationEvidence.NONE
        }
    }

    /**
     * Check one exact web address without putting the provider API key in the APK.
     * An unchecked result is unknown, never clean. Call from a background thread.
     */
    fun checkUrl(url: String): UrlReputation {
        val payload = JSONObject().put("url", url)
        return try {
            val conn = open("POST", "${Prefs.backendUrl}/reputation/url")
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json")
            conn.outputStream.bufferedWriter().use { it.write(payload.toString()) }
            if (conn.responseCode !in 200..299) {
                conn.disconnect()
                return UrlReputation(reason = "rejected")
            }
            val text = conn.inputStream.use { it.readBytes() }.toString(Charsets.UTF_8)
            conn.disconnect()
            val result = JSONObject(text)
            UrlReputation(
                checked = result.optBoolean("checked", false),
                malicious = result.optBoolean("malicious", false),
                threatTypes = stringList(result.optJSONArray("threat_types")),
                reason = result.optString("reason", "")
            )
        } catch (_: Exception) {
            UrlReputation(reason = "unavailable")
        }
    }

    /**
     * Ask the backend which of an app's domains and IPs are known-malicious.
     *
     * The indicators were pulled from the APK's own code, so they are app
     * content, not user data. Sent in one request: the backend holds the
     * VirusTotal quota and caches per indicator, so the fleet does not each burn
     * the rate limit re-checking the same popular hosts.
     *
     * Returns an empty list on any failure — this only ever adds detection, so a
     * failed lookup leaves the local IOC rules to do their job unchanged.
     */
    fun checkIndicators(domains: List<String>, ips: List<String>): List<String> {
        if (domains.isEmpty() && ips.isEmpty()) return emptyList()
        val body = JSONObject()
            .put("domains", JSONArray(domains))
            .put("ips", JSONArray(ips))
        return try {
            val conn = open("POST", "${Prefs.backendUrl}/reputation/indicators")
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json")
            conn.outputStream.bufferedWriter().use { it.write(body.toString()) }
            if (conn.responseCode !in 200..299) { conn.disconnect(); return emptyList() }
            val text = conn.inputStream.use { it.readBytes() }.toString(Charsets.UTF_8)
            conn.disconnect()
            val o = JSONObject(text)
            if (!o.optBoolean("checked", false)) emptyList()
            else stringList(o.optJSONArray("malicious_domains")) +
                stringList(o.optJSONArray("malicious_ips"))
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun stringList(arr: JSONArray?): List<String> {
        if (arr == null) return emptyList()
        return buildList { for (i in 0 until arr.length()) add(arr.getString(i)) }
    }

    private fun postTelemetry(payload: JSONObject): Boolean = try {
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
