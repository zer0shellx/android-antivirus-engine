package com.sentinel.antivirus.data.deep

/**
 * Everything known about one app, from both scan stages, in the shape rules are
 * written against.
 *
 * [deepComplete] matters: absent evidence is not absent behaviour. A rule that
 * needs DEX strings must not quietly pass when the DEX could not be read, or an
 * app that resists analysis would score *better* than one that cooperates.
 */
data class ScanEvidence(
    val permissions: Set<String> = emptySet(),
    val strings: Set<String> = emptySet(),
    val nativeLibCount: Int = 0,
    val maxEntropy: Double = 0.0,
    val installerUnknown: Boolean = false,
    val hasUnprotectedExported: Boolean = false,
    val deepComplete: Boolean = false,

    /**
     * Methods the code actually links against, from the DEX reference table.
     *
     * Distinct from [strings] and far stronger: a string match means the
     * characters appear somewhere, an API call means the app genuinely calls it.
     */
    val apiCalls: Set<String> = emptySet(),

    /** What the signing certificate says. See [CertificateEvidence]. */
    val certificate: CertificateEvidence = CertificateEvidence.NONE,

    /** This package was previously signed by a different key. */
    val signerChanged: Boolean = false,

    /** A split APK is signed by a different key than the base. */
    val splitSignerMismatch: Boolean = false,

    /** Network and filesystem indicators recovered from the strings. */
    val ioc: IocEvidence = IocEvidence.NONE,

    /** What the compiled manifest declares. See [ComponentEvidence]. */
    val components: ComponentEvidence = ComponentEvidence.NONE,

    /** Symbols and dependencies from bundled native libraries. */
    val native: NativeEvidence = NativeEvidence.NONE,

    /** Packing, obfuscation, hidden payloads and archive abuse. */
    val evasion: EvasionEvidence = EvasionEvidence.NONE,

    /** Sensitive data reaching an exfiltration point, from data-flow analysis. */
    val taint: TaintEvidence = TaintEvidence.NONE,

    /** Third-party hash reputation from the cloud backend (VirusTotal). */
    val reputation: ReputationEvidence = ReputationEvidence.NONE
)

/**
 * One heuristic, loaded from `assets/heuristics.json` (generated from
 * `signatures/heuristics.yaml`).
 *
 * A rule fires only when **every** condition it declares is satisfied. Combining
 * conditions is the entire point: `SEND_SMS` alone is a messaging app, and
 * accessibility alone is a screen reader. `SEND_SMS` **and** accessibility
 * **and** a reflection loader **and** a hardcoded URL is a banking trojan.
 */
data class Rule(
    val id: String,
    val name: String,
    val category: String,
    val severity: String,
    val score: Int,
    val description: String,
    /**
     * MITRE ATT&CK for Mobile technique ids this rule maps to, e.g. `T1636`.
     *
     * Per-rule and specific, unlike the backend's category-level export mapping:
     * a rule knows exactly which behaviour it catches, so it can name the precise
     * technique. Surfaced in the verdict so a finding lands in the shared
     * vocabulary defenders reason with.
     */
    val attackTechniques: List<String> = emptyList(),
    val permissionsAll: List<String> = emptyList(),
    val permissionsAny: List<String> = emptyList(),
    val stringsAll: List<String> = emptyList(),
    val stringsAny: List<String> = emptyList(),
    val entropyAbove: Double? = null,
    val nativeLibsMin: Int? = null,
    val installerUnknown: Boolean = false,
    val exportedUnprotected: Boolean = false,

    /** Every one of these APIs must be called. Structural, not string matching. */
    val apiCallsAll: List<String> = emptyList(),
    /** At least one of these APIs must be called. */
    val apiCallsAny: List<String> = emptyList(),

    // ---- certificate conditions ----
    val certDebug: Boolean = false,
    val certExpired: Boolean = false,
    val certSelfSigned: Boolean = false,
    val certWeakSignature: Boolean = false,
    /** Fires when the key is *below* this bit length. 2048 is the modern RSA floor. */
    val certKeyBitsBelow: Int? = null,
    /** Fires when the certificate's validity span is shorter than this. */
    val certValidityDaysBelow: Long? = null,
    /** The package was previously signed by a different key. */
    val signerChanged: Boolean = false,
    /** The APKs in this install disagree on their signing key. */
    val splitSignerMismatch: Boolean = false,

    // ---- IOC conditions ----
    /** At least one hardcoded URL or domain matches one of these substrings. */
    val iocDomainsAny: List<String> = emptyList(),
    /** At least this many routable IPv4 literals are embedded. */
    val iocIpsMin: Int? = null,
    /** At least this many domains use a throwaway TLD. */
    val iocSuspiciousTldMin: Int? = null,
    /** At least this many plain-HTTP URLs are embedded. */
    val iocCleartextUrlsMin: Int? = null,
    /** The app embeds a cryptocurrency wallet address. */
    val iocCryptoAddress: Boolean = false,

    // ---- component conditions ----
    /** At least this many components are exported with no permission guard. */
    val exportedUnprotectedMin: Int? = null,
    /** The app declares a component of this type that is exported and unguarded. */
    val exportedUnprotectedType: String? = null,
    /** The app is marked debuggable -- shipped with debugging left on. */
    val manifestDebuggable: Boolean = false,
    /** The manifest permits cleartext HTTP app-wide. */
    val manifestCleartext: Boolean = false,
    /** Declares a deep-link scheme, e.g. an app claiming http/https links. */
    val deepLinkSchemeAny: List<String> = emptyList(),
    /** Registers a receiver for at least this many broadcast actions. */
    val receiverActionsAny: List<String> = emptyList(),

    // ---- native code conditions ----
    /** A bundled .so imports at least one of these functions. */
    val nativeImportsAny: List<String> = emptyList(),
    /** A bundled .so imports every one of these. */
    val nativeImportsAll: List<String> = emptyList(),

    // ---- anti-evasion conditions ----
    /** Identifier obfuscation scores above this (0..100). Never use alone. */
    val obfuscationScoreAbove: Int? = null,
    /** A commercial packer's marker files are present. */
    val packerDetected: Boolean = false,
    /** Executable code sits outside the paths Android loads from. */
    val hiddenPayload: Boolean = false,
    /** That hidden code is specifically this format: `dex`, `elf` or `zip`. */
    val hiddenPayloadFormat: String? = null,
    /** The archive expands far past any legitimate size. */
    val zipBomb: Boolean = false,
    /** Duplicate names, traversal paths — defects no build tool produces. */
    val archiveMalformed: Boolean = false,
    /** References at least this many emulator-detection markers. */
    val emulatorChecksMin: Int? = null,
    /** Looks for at least this many security products by package name. */
    val antivirusChecksMin: Int? = null,

    // ---- data-flow (taint) conditions ----
    /** A tracked flow exists whose source kind is one of these. */
    val taintSourceAny: List<String> = emptyList(),
    /** ...and whose sink is this. Combined with [taintSourceAny] to name a flow. */
    val taintSink: String? = null,

    // ---- reputation conditions ----
    /** At least this many third-party engines flagged the hash as malicious. */
    val reputationMaliciousMin: Int? = null,
    /** The app carries a domain or IP the cloud flagged as malicious. */
    val reputationBadIndicator: Boolean = false
) {
    /**
     * True when this rule needs the APK opened and its code read.
     *
     * Certificate conditions are excluded on purpose: the certificate is read
     * from the archive's META-INF, which does not require a complete DEX walk.
     * So are the archive-structure conditions — a packer marker is a filename in
     * the zip index, and that index stays readable when the code does not.
     *
     * The evasion conditions derived from the *string table* are included, since
     * those do need the DEX read.
     */
    val needsDeepScan: Boolean
        get() = stringsAll.isNotEmpty() || stringsAny.isNotEmpty() ||
            apiCallsAll.isNotEmpty() || apiCallsAny.isNotEmpty() ||
            obfuscationScoreAbove != null || emulatorChecksMin != null ||
            antivirusChecksMin != null || taintSink != null
}

/** A rule that fired, and why. The reasons are shown to the user verbatim. */
data class RuleHit(val rule: Rule, val matchedStrings: List<String>)

/**
 * Evaluates heuristic rules against collected evidence.
 *
 * Pure Kotlin with no Android imports, so the whole detection logic is unit
 * testable without an emulator — which for a security control is the difference
 * between "we think it works" and "we know it does".
 */
object RuleEngine {

    /**
     * Rules that fired, highest score first.
     *
     * String matching is case-insensitive and substring-based: a rule looking
     * for `sendTextMessage` should hit `Landroid/telephony/SmsManager;->sendTextMessage`.
     */
    fun evaluate(evidence: ScanEvidence, rules: List<Rule>): List<RuleHit> =
        rules.mapNotNull { rule -> match(rule, evidence) }
            .sortedByDescending { it.rule.score }

    private fun match(rule: Rule, e: ScanEvidence): RuleHit? {
        // A string rule cannot be judged without strings. Skipping it is
        // correct; treating it as "did not fire" would reward an unreadable APK.
        if (rule.needsDeepScan && !e.deepComplete) return null

        if (rule.permissionsAll.isNotEmpty() && !e.permissions.containsAll(rule.permissionsAll)) return null
        if (rule.permissionsAny.isNotEmpty() && rule.permissionsAny.none { it in e.permissions }) return null

        val matched = mutableListOf<String>()

        if (rule.stringsAll.isNotEmpty()) {
            val hits = rule.stringsAll.mapNotNull { needle -> findString(e, needle) }
            if (hits.size != rule.stringsAll.size) return null
            matched += hits
        }
        if (rule.stringsAny.isNotEmpty()) {
            val hits = rule.stringsAny.mapNotNull { needle -> findString(e, needle) }
            if (hits.isEmpty()) return null
            matched += hits
        }

        // API calls are structural: the method is in the DEX reference table, so
        // the app genuinely links against it rather than merely mentioning it.
        if (rule.apiCallsAll.isNotEmpty()) {
            val hits = rule.apiCallsAll.mapNotNull { needle -> findApi(e, needle) }
            if (hits.size != rule.apiCallsAll.size) return null
            matched += hits
        }
        if (rule.apiCallsAny.isNotEmpty()) {
            val hits = rule.apiCallsAny.mapNotNull { needle -> findApi(e, needle) }
            if (hits.isEmpty()) return null
            matched += hits
        }

        rule.entropyAbove?.let { if (e.maxEntropy < it) return null }
        rule.nativeLibsMin?.let { if (e.nativeLibCount < it) return null }
        if (rule.installerUnknown && !e.installerUnknown) return null
        if (rule.exportedUnprotected && !e.hasUnprotectedExported) return null

        // ---- certificate ----
        // Each check also requires the certificate to have been read: an APK
        // whose signature block is unreadable must not satisfy "not expired".
        val cert = e.certificate
        if (rule.certDebug && !(cert.complete && cert.debugCertificate)) return null
        if (rule.certExpired && !(cert.complete && cert.expired)) return null
        if (rule.certSelfSigned && !(cert.complete && cert.selfSigned)) return null
        if (rule.certWeakSignature && !(cert.complete && cert.weakSignatureAlgorithm)) return null
        rule.certKeyBitsBelow?.let {
            // keySizeBits == 0 means "unknown", which is not the same as "small".
            if (!cert.complete || cert.keySizeBits <= 0 || cert.keySizeBits >= it) return null
        }
        rule.certValidityDaysBelow?.let {
            if (!cert.complete || cert.validityDays <= 0 || cert.validityDays >= it) return null
        }
        if (rule.signerChanged && !e.signerChanged) return null
        if (rule.splitSignerMismatch && !e.splitSignerMismatch) return null

        // ---- indicators of compromise ----
        if (rule.iocDomainsAny.isNotEmpty()) {
            val hit = rule.iocDomainsAny.firstNotNullOfOrNull { needle -> findIoc(e, needle) }
                ?: return null
            matched += hit
        }
        rule.iocIpsMin?.let { if (e.ioc.ipAddresses.size < it) return null }
        rule.iocSuspiciousTldMin?.let {
            if (e.ioc.suspiciousTlds.size < it) return null
            matched += e.ioc.suspiciousTlds.take(3)
        }
        rule.iocCleartextUrlsMin?.let {
            if (e.ioc.cleartextUrls.size < it) return null
            matched += e.ioc.cleartextUrls.take(2)
        }
        if (rule.iocCryptoAddress) {
            val addr = e.ioc.cryptoAddresses.firstOrNull() ?: return null
            matched += addr
        }

        // ---- manifest components ----
        // Each requires a parsed manifest: an unreadable one told us nothing,
        // and must not read as "no exported components".
        val comp = e.components
        rule.exportedUnprotectedMin?.let {
            if (!comp.complete || comp.exportedUnprotected.size < it) return null
            matched += comp.exportedUnprotected.take(3).map { c -> "${c.type} ${c.name}" }
        }
        rule.exportedUnprotectedType?.let { type ->
            if (!comp.complete) return null
            val hit = comp.exportedUnprotected.firstOrNull { c -> c.type == type } ?: return null
            matched += "${hit.type} ${hit.name}"
        }
        if (rule.manifestDebuggable && !(comp.complete && comp.debuggable)) return null
        if (rule.manifestCleartext && !(comp.complete && comp.usesCleartextTraffic == true)) return null
        if (rule.deepLinkSchemeAny.isNotEmpty()) {
            if (!comp.complete) return null
            val hit = comp.deepLinkSchemes.firstOrNull { s ->
                rule.deepLinkSchemeAny.any { it.equals(s, ignoreCase = true) }
            } ?: return null
            matched += "scheme: $hit"
        }
        // ---- native code ----
        // Requires a parsed ELF: a library we could not read is opaque, not safe.
        if (rule.nativeImportsAny.isNotEmpty()) {
            if (!e.native.complete) return null
            val hit = rule.nativeImportsAny.firstOrNull { e.native.imports(it) } ?: return null
            matched += "native: $hit"
        }
        if (rule.nativeImportsAll.isNotEmpty()) {
            if (!e.native.complete) return null
            if (!rule.nativeImportsAll.all { e.native.imports(it) }) return null
            matched += rule.nativeImportsAll.take(3).map { "native: $it" }
        }

        // ---- anti-evasion ----
        // Same discipline as everywhere else: an archive we could not walk told
        // us nothing, and "no packer marker found" in that case is not a fact.
        val ev = e.evasion
        rule.obfuscationScoreAbove?.let {
            if (!ev.complete || ev.obfuscationScore <= it) return null
            matched += "obfuscation score ${ev.obfuscationScore}"
        }
        if (rule.packerDetected) {
            if (!ev.complete) return null
            val packer = ev.packers.firstOrNull() ?: return null
            matched += "packer: $packer"
        }
        if (rule.hiddenPayload) {
            if (!ev.complete) return null
            val payload = ev.hiddenPayloads.firstOrNull() ?: return null
            matched += "hidden ${payload.format}: ${payload.entry}"
        }
        rule.hiddenPayloadFormat?.let { format ->
            if (!ev.complete) return null
            val payload = ev.hiddenPayloads.firstOrNull { it.format == format } ?: return null
            matched += "hidden ${payload.format}: ${payload.entry}"
        }
        if (rule.zipBomb && !(ev.complete && ev.zipBomb)) return null
        if (rule.archiveMalformed) {
            if (!ev.complete) return null
            val defect = ev.malformed.firstOrNull() ?: return null
            matched += defect
        }
        rule.emulatorChecksMin?.let {
            if (!ev.complete || ev.emulatorChecks.size < it) return null
            matched += ev.emulatorChecks.take(3)
        }
        rule.antivirusChecksMin?.let {
            if (!ev.complete || ev.antivirusChecks.size < it) return null
            matched += ev.antivirusChecks.take(3)
        }

        // ---- data flow ----
        // A flow is the strongest evidence the engine produces, but only a walked
        // DEX can produce one; an incomplete taint result is silence, not a
        // clean bill, so a taint rule cannot fire on it.
        rule.taintSink?.let { sink ->
            if (!e.taint.complete) return null
            val flow = e.taint.flows.firstOrNull {
                it.sink == sink && (rule.taintSourceAny.isEmpty() || it.source in rule.taintSourceAny)
            } ?: return null
            matched += "flow: ${flow.source} -> ${flow.sink}"
        }

        // ---- reputation ----
        // Only a completed lookup carries a count; an unchecked result is "we did
        // not ask", not "nothing found", so a reputation rule cannot fire on it.
        // The strong-consensus case is handled in VerdictEngine; this is the
        // weaker band, where a detection or two adds weight without convicting.
        rule.reputationMaliciousMin?.let {
            if (!e.reputation.checked || e.reputation.malicious < it) return null
            matched += "${e.reputation.malicious} engines flagged this hash"
        }
        if (rule.reputationBadIndicator) {
            val indicator = e.reputation.flaggedIndicators.firstOrNull() ?: return null
            matched += "known-malicious endpoint: $indicator"
        }

        if (rule.receiverActionsAny.isNotEmpty()) {
            if (!comp.complete) return null
            val allActions = comp.components.flatMap { it.actions }
            val hit = allActions.firstOrNull { a ->
                rule.receiverActionsAny.any { a.contains(it, ignoreCase = true) }
            } ?: return null
            matched += hit
        }

        // A rule with no conditions would fire on everything.
        if (isEmpty(rule)) return null

        return RuleHit(rule, matched.distinct().take(5))
    }

    private fun findString(e: ScanEvidence, needle: String): String? {
        val lower = needle.lowercase()
        return e.strings.firstOrNull { it.lowercase().contains(lower) }
    }

    private fun findApi(e: ScanEvidence, needle: String): String? {
        val lower = needle.lowercase()
        return e.apiCalls.firstOrNull { it.lowercase().contains(lower) }
    }

    /** Search both the extracted domains and the full URLs. */
    private fun findIoc(e: ScanEvidence, needle: String): String? {
        val lower = needle.lowercase()
        return e.ioc.domains.firstOrNull { it.contains(lower) }
            ?: e.ioc.urls.firstOrNull { it.lowercase().contains(lower) }
    }

    private fun isEmpty(r: Rule): Boolean =
        r.permissionsAll.isEmpty() && r.permissionsAny.isEmpty() &&
            r.stringsAll.isEmpty() && r.stringsAny.isEmpty() &&
            r.apiCallsAll.isEmpty() && r.apiCallsAny.isEmpty() &&
            r.entropyAbove == null && r.nativeLibsMin == null &&
            !r.installerUnknown && !r.exportedUnprotected &&
            !r.certDebug && !r.certExpired && !r.certSelfSigned &&
            !r.certWeakSignature && r.certKeyBitsBelow == null &&
            r.certValidityDaysBelow == null && !r.signerChanged &&
            !r.splitSignerMismatch &&
            r.iocDomainsAny.isEmpty() && r.iocIpsMin == null &&
            r.iocSuspiciousTldMin == null && r.iocCleartextUrlsMin == null &&
            !r.iocCryptoAddress &&
            r.exportedUnprotectedMin == null && r.exportedUnprotectedType == null &&
            !r.manifestDebuggable && !r.manifestCleartext &&
            r.deepLinkSchemeAny.isEmpty() && r.receiverActionsAny.isEmpty() &&
            r.nativeImportsAny.isEmpty() && r.nativeImportsAll.isEmpty() &&
            r.obfuscationScoreAbove == null && !r.packerDetected &&
            !r.hiddenPayload && r.hiddenPayloadFormat == null &&
            !r.zipBomb && !r.archiveMalformed &&
            r.emulatorChecksMin == null && r.antivirusChecksMin == null &&
            r.taintSink == null && r.reputationMaliciousMin == null &&
            !r.reputationBadIndicator
}
