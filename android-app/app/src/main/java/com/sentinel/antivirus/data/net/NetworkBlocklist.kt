package com.sentinel.antivirus.data.net

import android.content.Context
import android.util.AtomicFile
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

data class NetworkBlocklistBundle(
    val version: Int,
    val updatedAt: String?,
    val domains: Set<String>,
    val ips: Set<String>
)

/** Verified, persistent network intelligence used by the DNS VPN. */
object NetworkBlocklist {
    private const val FILE_NAME = "network_blocklist.json"
    private const val MAX_INDICATORS = 8_000

    private val empty = NetworkBlocklistBundle(0, null, emptySet(), emptySet())

    @Volatile private var loaded = false
    @Volatile private var current = empty
    @Volatile private var currentFilter = NetworkFilter(NetworkFilter.SEED_BLOCKLIST)

    @Synchronized
    fun load(ctx: Context) {
        if (loaded) return
        val file = AtomicFile(File(ctx.applicationContext.filesDir, FILE_NAME))
        val body = runCatching {
            file.openRead().bufferedReader().use { it.readText() }
        }.getOrNull()
        accept(0, body)?.let(::install)
        loaded = true
    }

    /** Accept only a valid same/newer signed body, persist it, then hot-swap the VPN filter. */
    @Synchronized
    fun applyUpdate(ctx: Context, body: String): Boolean {
        load(ctx)
        val candidate = accept(current.version, body) ?: return false
        val atomic = AtomicFile(File(ctx.applicationContext.filesDir, FILE_NAME))
        val output = try {
            atomic.startWrite()
        } catch (_: Exception) {
            return false
        }
        try {
            output.write(body.toByteArray(Charsets.UTF_8))
            atomic.finishWrite(output)
        } catch (_: Exception) {
            atomic.failWrite(output)
            return false
        }
        install(candidate)
        return true
    }

    fun filter(): NetworkFilter = currentFilter

    val version: Int get() = current.version

    private fun install(bundle: NetworkBlocklistBundle) {
        current = bundle
        currentFilter = NetworkFilter(
            blockedDomains = NetworkFilter.SEED_BLOCKLIST + bundle.domains,
            blockedIps = bundle.ips
        )
    }

    /** Pure validation seam used by JVM tests and by both disk/network input. */
    internal fun accept(currentVersion: Int, body: String?): NetworkBlocklistBundle? {
        if (body.isNullOrBlank()) return null
        return try {
            val root = JSONObject(body)
            val version = root.getInt("version")
            if (version < currentVersion || version < 0) return null
            val domainsArray = root.getJSONArray("domains")
            val ipsArray = root.getJSONArray("ips")
            if (domainsArray.length() > MAX_INDICATORS || ipsArray.length() > MAX_INDICATORS) {
                return null
            }
            val domains = strings(domainsArray) { validDomain(it) } ?: return null
            val ips = strings(ipsArray) { validIpv4(it) } ?: return null
            // A positive-version empty bundle could silently disarm the remote
            // list. Version zero is the honest "not populated yet" bootstrap.
            if (version > 0 && domains.isEmpty() && ips.isEmpty()) return null
            NetworkBlocklistBundle(
                version = version,
                updatedAt = root.optString("updated_at").takeIf { it.isNotBlank() },
                domains = domains,
                ips = ips
            )
        } catch (_: Exception) {
            null
        }
    }

    private fun strings(array: JSONArray, valid: (String) -> Boolean): Set<String>? {
        val values = LinkedHashSet<String>()
        for (i in 0 until array.length()) {
            val value = array.optString(i).trim().lowercase().removeSuffix(".")
            if (!valid(value)) return null
            values.add(value)
        }
        return values
    }

    private fun validDomain(domain: String): Boolean {
        if (domain.length !in 3..253 || '.' !in domain || ".." in domain) return false
        return domain.split('.').all { label ->
            label.length in 1..63 &&
                !label.startsWith('-') && !label.endsWith('-') &&
                label.all { it in 'a'..'z' || it in '0'..'9' || it == '-' }
        }
    }

    private fun validIpv4(ip: String): Boolean {
        val parts = ip.split('.')
        return parts.size == 4 && parts.all { part ->
            part.isNotEmpty() && part.length <= 3 && part.all(Char::isDigit) &&
                (part.toIntOrNull() ?: -1) in 0..255
        }
    }
}
