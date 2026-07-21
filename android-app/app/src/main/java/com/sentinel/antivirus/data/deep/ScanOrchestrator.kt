package com.sentinel.antivirus.data.deep

import android.content.Context
import com.sentinel.antivirus.data.AppInfo
import com.sentinel.antivirus.data.Backend
import com.sentinel.antivirus.data.Hashing
import com.sentinel.antivirus.data.SignatureDb
import java.io.File

/** How far analysis went. Shown to the user, because it qualifies the verdict. */
enum class ScanDepth {
    /** Hash + signature lookup + manifest facts. Milliseconds. */
    FAST,

    /** The APK was opened and its code inspected. Seconds. */
    DEEP,

    /** Answered from an earlier identical scan. */
    CACHED
}

data class ScanOutcome(
    val verdict: ScanVerdict,
    val depth: ScanDepth,
    val md5: String?,
    val sha256: String?,
    val durationMs: Long
) {
    /** Copy the unified result onto the catalog model consumed by the UI. */
    fun applyTo(app: AppInfo) {
        app.md5 = md5
        app.sha256 = sha256
        app.sig = verdict.signature
        app.analysisVerdict = verdict
        app.scanDepth = depth
        app.scanState = when (verdict.verdict) {
            Verdict.UNKNOWN -> com.sentinel.antivirus.data.ScanState.FAILED
            Verdict.MALICIOUS -> com.sentinel.antivirus.data.ScanState.MATCHED
            else -> com.sentinel.antivirus.data.ScanState.CLEAN
        }
    }
}

/**
 * Decides how much work each app deserves.
 *
 * Deep scanning every app on every scan would be honest and unusable: opening
 * and parsing every APK on a phone costs seconds each and burns the battery
 * budget the brief grades us on. Deep scanning nothing means we only ever catch
 * malware someone else already catalogued.
 *
 * So: everything gets a fast pass, and only what the fast pass cannot dismiss
 * gets opened up.
 *
 * ```
 * hash -> known bad?           -> MALICIOUS, stop
 *      -> unchanged since last -> cached verdict, stop
 *      -> manifest looks risky -> DEEP scan
 *      -> otherwise            -> CLEAN (signature + manifest only)
 * ```
 */
object ScanOrchestrator {

    /**
     * Manifest-level score that earns a deep scan. Deliberately below
     * SUSPICIOUS: the point is to look closer at apps we are *unsure* about, not
     * only at ones already condemned.
     */
    private const val DEEP_SCAN_TRIGGER = 15

    /** Cap the indicators sent for a cloud check, to bound VirusTotal cost. */
    private const val MAX_INDICATOR_CHECKS = 15

    /**
     * The TensorFlow Lite model, loaded once and reused.
     *
     * Loading the interpreter and the model is not free, so it happens on the
     * first scan and is cached. Null when the native runtime is unavailable, in
     * which case the classifier uses its Kotlin fallback.
     */
    @Volatile
    private var tfliteModel: TfliteZeroDayModel? = null

    @Volatile
    private var tfliteLoaded = false

    /** The shared, lazily-loaded TFLite model. Public so the picked-file APK
     *  scanner runs the same trained model the installed-app scan does. */
    fun mlModel(ctx: Context): TfliteZeroDayModel? {
        if (!tfliteLoaded) {
            synchronized(this) {
                if (!tfliteLoaded) {
                    tfliteModel = TfliteZeroDayModel.load(ctx)
                    tfliteLoaded = true
                }
            }
        }
        return tfliteModel
    }

    fun scan(
        ctx: Context,
        app: AppInfo,
        forceDeep: Boolean = false,
        bypassCache: Boolean = false,
        checkReputation: Boolean = false
    ): ScanOutcome {
        val started = System.currentTimeMillis()
        SignatureDb.load(ctx)
        RuleDb.load(ctx)

        val path = app.srcDir
            ?: return ScanOutcome(
                VerdictEngine.decide(null, emptyList(), scanCompleted = false, deepCompleted = false),
                ScanDepth.FAST, null, null, System.currentTimeMillis() - started
            )

        val hashes = try {
            Hashing.hash(File(path))
        } catch (_: Exception) {
            // Unreadable APK. UNKNOWN, never CLEAN.
            return ScanOutcome(
                VerdictEngine.decide(null, emptyList(), scanCompleted = false, deepCompleted = false),
                ScanDepth.FAST, null, null, System.currentTimeMillis() - started
            )
        }

        // 1. Known hash: nothing else can change the answer.
        val signature = SignatureDb.match(hashes.md5, hashes.sha256)
        if (signature != null) {
            val verdict = VerdictEngine.decide(signature, emptyList(), scanCompleted = true, deepCompleted = false)
            ScanCache.put(ctx, app.pkg, hashes.sha256, RuleDb.version, verdict)
            return ScanOutcome(
                verdict, ScanDepth.FAST, hashes.md5, hashes.sha256,
                System.currentTimeMillis() - started
            )
        }

        // 2. Same bytes, same rules as last time: the answer cannot have changed.
        // A forced deep scan must not accept an earlier manifest-only cached
        // answer. Package events deliberately pay for fresh code inspection.
        if (!bypassCache && !forceDeep) {
            ScanCache.get(ctx, app.pkg, hashes.sha256, RuleDb.version)?.let { cached ->
                return ScanOutcome(
                    cached, ScanDepth.CACHED, hashes.md5, hashes.sha256,
                    System.currentTimeMillis() - started
                )
            }
        }

        // 2.5 Third-party reputation on the hash, for targeted scans only.
        // A newly installed or updated package, or one app the user asked about,
        // is worth a cloud lookup; a full-device sweep is not, because it would
        // burn through VirusTotal's per-minute quota in seconds. The lookup only
        // ever adds detection, so when it is skipped or fails the scan proceeds
        // on local evidence exactly as before.
        val reputation =
            if (checkReputation) Backend.fetchReputation(hashes.sha256) else ReputationEvidence.NONE

        // A strong third-party consensus is a fact about the exact bytes, like a
        // local hash match, so it ends the scan here rather than paying for a
        // deep analysis whose answer cannot change the verdict.
        if (reputation.knownMalicious) {
            val verdict = VerdictEngine.decide(
                null, emptyList(), scanCompleted = true, deepCompleted = false, reputation = reputation
            )
            ScanCache.put(ctx, app.pkg, hashes.sha256, RuleDb.version, verdict)
            return ScanOutcome(
                verdict, ScanDepth.FAST, hashes.md5, hashes.sha256,
                System.currentTimeMillis() - started
            )
        }

        // 3. Manifest facts are free -- we already collected them at startup.
        val manifest = manifestEvidence(app, deepComplete = false).copy(reputation = reputation)
        val manifestHits = RuleEngine.evaluate(manifest, RuleDb.rules)
        val manifestScore = manifestHits.sumOf { it.rule.score }

        // 4. Nothing interesting? Do not spend seconds opening the APK.
        if (!forceDeep && manifestScore < DEEP_SCAN_TRIGGER) {
            val verdict = VerdictEngine.decide(
                null, manifestHits, scanCompleted = true, deepCompleted = false, reputation = reputation
            )
            ScanCache.put(ctx, app.pkg, hashes.sha256, RuleDb.version, verdict)
            return ScanOutcome(
                verdict, ScanDepth.FAST, hashes.md5, hashes.sha256,
                System.currentTimeMillis() - started
            )
        }

        // 5. Worth a proper look: open it up.
        // Splits included: a dynamic feature module is a full APK that arrives
        // after install and is loaded at runtime, so scanning only the base
        // examines the part an attacker has least reason to use.
        val deep = ApkInspector.inspectAll(File(path), app.splitDirs.map(::File))

        // A signer change means the app was replaced, not updated -- Android
        // refuses same-key updates otherwise. Compare before recording, or the
        // baseline overwrites the very thing we are testing against.
        val signerChanged = SignerRegistry.hasChanged(
            ctx, app.pkg, deep.certificate.fingerprintSha256
        )
        SignerRegistry.remember(ctx, app.pkg, deep.certificate.fingerprintSha256)

        // With the code read, check the domains and IPs it carries against the
        // cloud -- an app whose own hash is unknown can still be caught by a C2
        // host baked into it. Same gate as the file lookup: targeted scans only,
        // so a full-device sweep never floods the quota.
        val reputationWithIndicators = if (checkReputation) {
            val flagged = Backend.checkIndicators(
                domains = deep.ioc.domains.take(MAX_INDICATOR_CHECKS),
                ips = deep.ioc.ipAddresses.take(MAX_INDICATOR_CHECKS)
            )
            reputation.copy(flaggedIndicators = flagged)
        } else {
            reputation
        }

        val full = manifestEvidence(app, deepComplete = deep.complete).copy(
            strings = deep.strings,
            apiCalls = deep.apiCalls,
            certificate = deep.certificate,
            signerChanged = signerChanged,
            splitSignerMismatch = deep.splitSignerMismatch,
            ioc = deep.ioc,
            components = deep.components,
            native = deep.native,
            evasion = deep.evasion,
            taint = deep.taint,
            reputation = reputationWithIndicators,
            nativeLibCount = deep.nativeLibs.size,
            maxEntropy = deep.maxEntropy,
            deepComplete = deep.complete
        )
        val hits = RuleEngine.evaluate(full, RuleDb.rules)
        // The ML second opinion, over the same evidence, run through the
        // TensorFlow Lite model when its runtime is present (Kotlin fallback
        // otherwise). It can raise a clean verdict when the whole picture looks
        // malicious without any single rule firing -- the zero-day case -- and
        // never lowers one.
        val ml = ZeroDayClassifier.classify(full, tflite = mlModel(ctx))
        val verdict = VerdictEngine.decide(
            null, hits, scanCompleted = true, deepCompleted = deep.complete,
            reputation = reputationWithIndicators, ml = ml
        )

        // Only cache a complete analysis. Caching a failed deep scan would make
        // the failure permanent until the app changed.
        if (deep.complete) ScanCache.put(ctx, app.pkg, hashes.sha256, RuleDb.version, verdict)

        return ScanOutcome(
            verdict, ScanDepth.DEEP, hashes.md5, hashes.sha256,
            System.currentTimeMillis() - started
        )
    }

    private fun manifestEvidence(app: AppInfo, deepComplete: Boolean) = ScanEvidence(
        permissions = app.perms.toSet(),
        installerUnknown = app.installer == "Unknown source",
        hasUnprotectedExported = app.services.any { it.flag },
        deepComplete = deepComplete
    )
}
