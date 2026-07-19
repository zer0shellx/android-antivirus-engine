package com.sentinel.antivirus.data

import android.content.Context
import com.sentinel.antivirus.data.deep.ScanDepth
import com.sentinel.antivirus.data.deep.ScanOrchestrator
import com.sentinel.antivirus.data.deep.Verdict
import com.sentinel.antivirus.data.deep.VerdictEngine

/**
 * Result of one full-device signature scan.
 *
 * [hashed] counts apps actually read, not apps attempted — an app whose APK
 * could not be opened was not hashed, and reporting it as such would overstate
 * what the scan covered. [failed] is the rest, and the UI must surface it: a
 * failed scan is not a clean one.
 */
data class ScanSummary(
    val hashed: Int,
    val matches: Int,
    val suspicious: Int = 0,
    val highRisk: Int = 0,
    val failed: Int
) {
    val attempted: Int get() = hashed + failed
}

object DeviceScanner {

    /**
     * Hash every installed app's APK and match it against [SignatureDb],
     * updating each [AppInfo]'s `sig`, `sha256` and `scanState` in place so the
     * whole UI reflects the results. Blocking — run on a background thread;
     * [onProgress] fires before each app is hashed.
     */
    fun run(
        ctx: Context,
        onProgress: (index: Int, total: Int, app: AppInfo) -> Unit
    ): ScanSummary {
        val apps = AppCatalog.apps
        var hashed = 0
        var matches = 0
        var suspicious = 0
        var highRisk = 0
        var failed = 0

        apps.forEachIndexed { i, app ->
            onProgress(i, apps.size, app)

            try {
                val outcome = ScanOrchestrator.scan(ctx, app)
                ScanResultProcessor.process(
                    ctx,
                    app,
                    outcome,
                    ScanTrigger.FULL_DEVICE,
                    notifyUser = false
                )
                if (outcome.sha256 != null) hashed++
                when (outcome.verdict.verdict) {
                    Verdict.MALICIOUS -> matches++
                    Verdict.HIGH_RISK -> highRisk++
                    Verdict.SUSPICIOUS -> suspicious++
                    Verdict.UNKNOWN -> failed++
                    Verdict.CLEAN -> Unit
                }
            } catch (_: Exception) {
                // Unreadable APK, I/O error, permission denied. The app is
                // *unknown*, not clean — leaving scanState alone here would let
                // a stale CLEAN from an earlier scan stand.
                app.scanState = ScanState.FAILED
                app.sha256 = null
                app.md5 = null
                app.sig = null
                app.analysisVerdict = VerdictEngine.decide(
                    signature = null,
                    hits = emptyList(),
                    scanCompleted = false,
                    deepCompleted = false
                )
                app.scanDepth = ScanDepth.FAST
                failed++
            }
        }
        return ScanSummary(
            hashed = hashed,
            matches = matches,
            suspicious = suspicious,
            highRisk = highRisk,
            failed = failed
        )
    }

    /**
     * Re-check already-hashed apps against the current definitions, and return
     * the ones newly found to be malicious.
     *
     * Call after a signature update. Yesterday's unknown app is today's known
     * threat the moment a definition lands naming its hash — without this, that
     * app stays marked clean until the user happens to run a scan by hand, which
     * is the whole reason definitions are updated daily.
     *
     * Costs nothing: the SHA-256 of every scanned app is already stored, so no
     * APK is read again. Apps never scanned, or whose scan failed, are skipped —
     * we have no hash for them and must not invent a verdict.
     */
    fun rematchWithCurrentSignatures(): List<AppInfo> {
        val newlyMatched = mutableListOf<AppInfo>()

        AppCatalog.apps.forEach { app ->
            val sha = app.sha256 ?: return@forEach
            if (app.scanState == ScanState.FAILED || app.scanState == ScanState.NOT_SCANNED) {
                return@forEach
            }

            // md5 is not retained; sha256 is the stronger identifier and the one
            // SignatureDb checks first anyway.
            val match = SignatureDb.match(md5 = null, sha256 = sha)
            when {
                match != null && app.sig == null -> {
                    app.sig = match
                    app.scanState = ScanState.MATCHED
                    app.analysisVerdict = VerdictEngine.decide(
                        signature = match,
                        hits = app.analysisVerdict?.hits.orEmpty(),
                        scanCompleted = true,
                        deepCompleted = app.scanDepth == ScanDepth.DEEP
                    )
                    newlyMatched.add(app)
                    if (!com.sentinel.antivirus.core.Prefs.isIgnored(app.id)) {
                        Backend.reportDetection(sha, null, app.pkg, match)
                    }
                }
                // The definition that flagged it was withdrawn — a false
                // positive being corrected. Clear it rather than leaving a
                // detection the database no longer supports.
                match == null && app.sig != null -> {
                    app.sig = null
                    app.scanState = ScanState.CLEAN
                    app.analysisVerdict = null
                }
            }
        }
        return newlyMatched
    }
}
