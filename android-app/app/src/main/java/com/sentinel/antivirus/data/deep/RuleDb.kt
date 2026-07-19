package com.sentinel.antivirus.data.deep

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

/**
 * The heuristic rules, loaded from `assets/heuristics.json` (generated from
 * `signatures/heuristics.yaml` by `generate_heuristics.py`).
 *
 * Mirrors [com.sentinel.antivirus.data.SignatureDb]: parsed once per process,
 * off the main thread, and fails to an empty list rather than throwing. An empty
 * rule set means heuristics contribute nothing — the scanner degrades to
 * signature-only, which is weaker but never wrong.
 */
object RuleDb {

    private const val ASSET = "heuristics.json"

    @Volatile
    private var loaded = false

    var version: Int = 0
        private set

    var rules: List<Rule> = emptyList()
        private set

    val isLoaded: Boolean get() = loaded

    @Synchronized
    fun load(ctx: Context) {
        if (loaded) return
        val json = runCatching {
            ctx.assets.open(ASSET).bufferedReader().use { it.readText() }
        }.getOrNull()

        parse(json)?.let { (v, list) ->
            version = v
            rules = list
        }
        loaded = true
    }

    private fun parse(json: String?): Pair<Int, List<Rule>>? {
        if (json == null) return null
        return try {
            val root = JSONObject(json)
            val arr = root.getJSONArray("rules")
            val parsed = buildList {
                for (i in 0 until arr.length()) {
                    ruleFrom(arr.getJSONObject(i))?.let(::add)
                }
            }
            root.getInt("version") to parsed
        } catch (_: Exception) {
            null
        }
    }

    /** A rule that will not parse is dropped, not guessed at. */
    private fun ruleFrom(o: JSONObject): Rule? = try {
        Rule(
            id = o.getString("id"),
            name = o.getString("name"),
            category = o.getString("category"),
            severity = o.getString("severity"),
            score = o.getInt("score"),
            description = o.optString("description"),
            permissionsAll = strings(o.optJSONArray("permissions_all")),
            permissionsAny = strings(o.optJSONArray("permissions_any")),
            stringsAll = strings(o.optJSONArray("strings_all")),
            stringsAny = strings(o.optJSONArray("strings_any")),
            entropyAbove = if (o.has("entropy_above")) o.getDouble("entropy_above") else null,
            nativeLibsMin = if (o.has("native_libs_min")) o.getInt("native_libs_min") else null,
            installerUnknown = o.optBoolean("installer_unknown", false),
            exportedUnprotected = o.optBoolean("exported_unprotected", false),
            apiCallsAll = strings(o.optJSONArray("api_calls_all")),
            apiCallsAny = strings(o.optJSONArray("api_calls_any")),
            certDebug = o.optBoolean("cert_debug", false),
            certExpired = o.optBoolean("cert_expired", false),
            certSelfSigned = o.optBoolean("cert_self_signed", false),
            certWeakSignature = o.optBoolean("cert_weak_signature", false),
            certKeyBitsBelow = if (o.has("cert_key_bits_below")) o.getInt("cert_key_bits_below") else null,
            certValidityDaysBelow =
                if (o.has("cert_validity_days_below")) o.getLong("cert_validity_days_below") else null,
            signerChanged = o.optBoolean("signer_changed", false),
            splitSignerMismatch = o.optBoolean("split_signer_mismatch", false),
            iocDomainsAny = strings(o.optJSONArray("ioc_domains_any")),
            iocIpsMin = if (o.has("ioc_ips_min")) o.getInt("ioc_ips_min") else null,
            iocSuspiciousTldMin =
                if (o.has("ioc_suspicious_tld_min")) o.getInt("ioc_suspicious_tld_min") else null,
            iocCleartextUrlsMin =
                if (o.has("ioc_cleartext_urls_min")) o.getInt("ioc_cleartext_urls_min") else null,
            iocCryptoAddress = o.optBoolean("ioc_crypto_address", false),
            exportedUnprotectedMin =
                if (o.has("exported_unprotected_min")) o.getInt("exported_unprotected_min") else null,
            exportedUnprotectedType = o.optString("exported_unprotected_type").ifEmpty { null },
            manifestDebuggable = o.optBoolean("manifest_debuggable", false),
            manifestCleartext = o.optBoolean("manifest_cleartext", false),
            deepLinkSchemeAny = strings(o.optJSONArray("deep_link_scheme_any")),
            receiverActionsAny = strings(o.optJSONArray("receiver_actions_any")),
            nativeImportsAny = strings(o.optJSONArray("native_imports_any")),
            nativeImportsAll = strings(o.optJSONArray("native_imports_all")),
            obfuscationScoreAbove =
                if (o.has("obfuscation_score_above")) o.getInt("obfuscation_score_above") else null,
            packerDetected = o.optBoolean("packer_detected", false),
            hiddenPayload = o.optBoolean("hidden_payload", false),
            hiddenPayloadFormat = o.optString("hidden_payload_format").ifEmpty { null },
            zipBomb = o.optBoolean("zip_bomb", false),
            archiveMalformed = o.optBoolean("archive_malformed", false),
            emulatorChecksMin =
                if (o.has("emulator_checks_min")) o.getInt("emulator_checks_min") else null,
            antivirusChecksMin =
                if (o.has("antivirus_checks_min")) o.getInt("antivirus_checks_min") else null
        )
    } catch (_: Exception) {
        null
    }

    private fun strings(arr: JSONArray?): List<String> {
        if (arr == null) return emptyList()
        return buildList {
            for (i in 0 until arr.length()) add(arr.getString(i))
        }
    }
}
