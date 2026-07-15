package com.sentinel.antivirus.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.sentinel.antivirus.core.Prefs
import com.sentinel.antivirus.data.Backend
import com.sentinel.antivirus.data.Hashing
import com.sentinel.antivirus.data.ProtectionEvent
import com.sentinel.antivirus.data.ProtectionLog
import com.sentinel.antivirus.data.SignatureDb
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
        if (match != null) {
            // Not "blocked": PACKAGE_ADDED fires *after* the install completes,
            // and a user-space app cannot stop it. The app is on the device and
            // able to run. Saying otherwise would tell the user they are safe
            // when they are not.
            ProtectionLog.record(
                ProtectionEvent(
                    "Threat detected: $name",
                    "Matched signature ${match.name} (${match.category}) · installed — remove it now",
                    true,
                    System.currentTimeMillis()
                ),
                threat = true
            )
            ThreatNotifier.notifyThreat(context, name, match.name)
            Backend.reportDetection(hashes.sha256, hashes.md5, pkg, match, verdict = "flagged")
        } else {
            ProtectionLog.record(
                ProtectionEvent("Analyzed: $name", "Signature database · no match · clean", false, System.currentTimeMillis()),
                threat = false
            )
        }
    }
}
