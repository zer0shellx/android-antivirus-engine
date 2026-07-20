package com.sentinel.antivirus.data.deep

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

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

    /** A verified bundle from the backend, newer than the one in the APK. */
    private const val SYNCED_FILE = "heuristics_synced.json"

    @Volatile
    private var loaded = false

    var version: Int = 0
        private set

    var rules: List<Rule> = emptyList()
        private set

    /** Where the active rules came from: the APK, or a synced bundle. */
    var source: String = "bundled"
        private set

    /** Rule ids withdrawn by the backend. Kept for display and for tests. */
    var revoked: Set<String> = emptySet()
        private set

    val isLoaded: Boolean get() = loaded

    @Synchronized
    fun load(ctx: Context) {
        if (loaded) return

        // The APK's own bundle first, so a device that has never synced -- or
        // whose stored file is corrupt -- still has rules to work with.
        parse(runCatching {
            ctx.assets.open(ASSET).bufferedReader().use { it.readText() }
        }.getOrNull())?.let { bundle ->
            version = bundle.version
            rules = bundle.rules
            revoked = bundle.revoked
        }

        val synced = File(ctx.filesDir, SYNCED_FILE)
        if (synced.exists()) {
            parse(runCatching { synced.readText() }.getOrNull())?.let { bundle ->
                // A stored bundle older than the APK's means the app was updated
                // since the last sync. The newer rules win.
                if (bundle.version >= version) {
                    version = bundle.version
                    rules = bundle.rules
                    revoked = bundle.revoked
                    source = "synced"
                }
            }
        }

        rules = rules.filterNot { it.id in revoked }
        loaded = true
    }

    /**
     * Adopt a verified bundle from the backend.
     *
     * The caller must have checked the signature already — this decides only
     * whether the bundle is *newer*, which is a separate question a valid
     * signature cannot answer. Returns the number of active rules, or null when
     * the bundle was refused.
     */
    @Synchronized
    fun applyUpdate(ctx: Context, body: String): Int? {
        val bundle = accept(version, body) ?: return null

        version = bundle.version
        revoked = bundle.revoked
        rules = bundle.active
        source = "synced"
        loaded = true
        runCatching { File(ctx.filesDir, SYNCED_FILE).writeText(body) }
        return rules.size
    }

    /**
     * Whether a verified bundle may replace the one at [currentVersion].
     *
     * Pure, and separate from [applyUpdate], because this is the part that has
     * to be right: the file write is incidental, while these three refusals are
     * what stop a signed response from disarming the scanner. Returns null when
     * the bundle must be refused.
     */
    internal fun accept(currentVersion: Int, body: String): Bundle? {
        val bundle = parse(body) ?: return null

        // Anti-rollback. Replaying a genuinely signed older bundle would restore
        // rules we have since corrected, and -- worse -- resurrect any rule the
        // backend revoked, since revocation lives in the bundle that replaces
        // it. Equal versions pass so a re-sent bundle is a harmless retry.
        if (bundle.version < currentVersion) return null

        // An empty rule set verifies perfectly and detects nothing. Treating it
        // as valid would let one truncated file silently disarm the heuristics
        // while the app went on reporting the device protected.
        //
        // Measured after revocation, not before. Checking `rules` alone leaves
        // the same hole one step removed: a bundle that ships every rule and
        // revokes every rule passes a non-empty check and still arrives at zero
        // active rules. Revocation is meant to withdraw a bad rule, not to be a
        // remote off switch for the engine.
        if (bundle.active.isEmpty()) return null

        return bundle
    }

    /** Version, rules, and any ids the backend has withdrawn. */
    internal data class Bundle(
        val version: Int,
        val rules: List<Rule>,
        val revoked: Set<String>
    ) {
        /** Rules that will actually be evaluated: everything not revoked. */
        val active: List<Rule> get() = rules.filterNot { it.id in revoked }
    }

    internal fun parse(json: String?): Bundle? {
        if (json == null) return null
        return try {
            val root = JSONObject(json)
            val arr = root.getJSONArray("rules")
            val parsed = buildList {
                for (i in 0 until arr.length()) {
                    ruleFrom(arr.getJSONObject(i))?.let(::add)
                }
            }
            Bundle(root.getInt("version"), parsed, ids(root.optJSONArray("revoked")))
        } catch (_: Exception) {
            null
        }
    }

    private fun ids(arr: JSONArray?): Set<String> {
        if (arr == null) return emptySet()
        return buildSet {
            for (i in 0 until arr.length()) {
                arr.optString(i).takeIf { it.isNotBlank() }?.let(::add)
            }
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
            attackTechniques = strings(o.optJSONArray("attack")),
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
                if (o.has("antivirus_checks_min")) o.getInt("antivirus_checks_min") else null,
            taintSourceAny = strings(o.optJSONArray("taint_source_any")),
            taintSink = o.optString("taint_sink").ifEmpty { null },
            reputationMaliciousMin =
                if (o.has("reputation_malicious_min")) o.getInt("reputation_malicious_min") else null,
            reputationBadIndicator = o.optBoolean("reputation_bad_indicator", false)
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
