package com.sentinel.antivirus.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.sentinel.antivirus.core.Prefs
import com.sentinel.antivirus.data.Backend
import com.sentinel.antivirus.data.Hashing
import com.sentinel.antivirus.data.InstallScanner
import com.sentinel.antivirus.data.ProtectionEvent
import com.sentinel.antivirus.data.ProtectionLog
import com.sentinel.antivirus.data.SignatureDb
import com.sentinel.antivirus.data.deep.Verdict
import java.io.File

/**
 * Real-time protection worker: fires on every new/replaced package install,
 * hashes the freshly installed APK, and matches it against the signature
 * database — recording the result, notifying on a hit, and reporting
 * telemetry. Registered dynamically by [ProtectionService] because
 * PACKAGE_ADDED is not deliverable to manifest receivers on modern Android.
 */
class PackageInstallReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        // Ignore the "removed and immediately re-added" half of an update.
        if (intent.getBooleanExtra(Intent.EXTRA_REPLACING, false) &&
            intent.action == Intent.ACTION_PACKAGE_REMOVED
        ) return

        val pkg = intent.data?.schemeSpecificPart ?: return
        if (pkg == context.packageName) return

        Prefs.init(context)
        ProtectionLog.init(context)

        val pending = goAsync()
        Thread {
            try {
                // Parses the ~3 MB bundle on a cold process, no-ops on a warm
                // one. Must stay inside the worker: onReceive runs on the main
                // thread, and a broadcast that blocks there is an ANR.
                SignatureDb.load(context)
                analyze(context, pkg)
            } finally {
                pending.finish()
            }
        }.start()
    }

    private fun analyze(context: Context, pkg: String) {
        val pm = context.packageManager
        val label = try {
            val ai = pm.getApplicationInfo(pkg, 0)
            pm.getApplicationLabel(ai).toString() to ai.sourceDir
        } catch (_: Exception) {
            // The package vanished between the broadcast and now (installed then
            // immediately removed). Nothing to check and nothing to report.
            return
        }
        val (name, sourceDir) = label

        val hashes = try {
            Hashing.hash(File(sourceDir))
        } catch (_: Exception) {
            // We could not read the APK, so this app is unknown — not clean.
            // Returning silently used to leave no trace at all: the install
            // never appeared in the feed, and the user had no way to tell it had
            // gone unchecked.
            ProtectionLog.record(
                ProtectionEvent(
                    "Scan failed: $name",
                    "Could not read the APK · this app has NOT been checked",
                    true,
                    System.currentTimeMillis()
                ),
                threat = false
            )
            return
        }

        val match = SignatureDb.match(hashes.md5, hashes.sha256)

        // Full verdict, not just a hash lookup: signature + deep code analysis +
        // device evidence (installer, exported components) fused into one answer,
        // so a normal install gets a real "clean" rather than only "no match".
        // Not "blocked": PACKAGE_ADDED fires after the install completes and a
        // user-space app cannot stop it — the app is on the device and able to
        // run, so we report what it is and tell the user to act.
        val verdict = InstallScanner.assess(context, pkg, sourceDir, match)
        val now = System.currentTimeMillis()

        when (verdict.verdict) {
            Verdict.MALICIOUS -> {
                ProtectionLog.record(
                    ProtectionEvent(
                        "Threat detected: $name",
                        "Matched signature ${match?.name} (${match?.category}) · installed — remove it now",
                        true, now
                    ),
                    threat = true
                )
                match?.let { Backend.reportDetection(hashes.sha256, hashes.md5, pkg, it, verdict = "flagged") }
            }
            Verdict.HIGH_RISK -> ProtectionLog.record(
                ProtectionEvent("High-risk app installed: $name", verdict.reasons.firstOrNull() ?: "Multiple risk indicators · review it", true, now),
                threat = true
            )
            Verdict.SUSPICIOUS -> ProtectionLog.record(
                ProtectionEvent("Suspicious app installed: $name", verdict.reasons.firstOrNull() ?: "Some risky traits · review it", false, now),
                threat = false
            )
            Verdict.CLEAN -> ProtectionLog.record(
                ProtectionEvent("Scanned: $name", "No threats found · signature + code checks passed", false, now),
                threat = false
            )
            Verdict.UNKNOWN -> ProtectionLog.record(
                ProtectionEvent("Could not scan: $name", "This app was NOT checked — treat with caution", true, now),
                threat = false
            )
        }

        ThreatNotifier.notifyInstallResult(context, name, verdict)
    }
}
