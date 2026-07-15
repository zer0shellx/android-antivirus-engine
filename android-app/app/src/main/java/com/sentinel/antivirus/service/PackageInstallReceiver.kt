package com.sentinel.antivirus.service

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import com.sentinel.antivirus.R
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
            return
        }
        val (name, sourceDir) = label

        val hashes = try {
            Hashing.hash(File(sourceDir))
        } catch (_: Exception) {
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
            notifyThreat(context, name, match.name)
            Backend.reportDetection(hashes.sha256, hashes.md5, pkg, match, verdict = "flagged")
        } else {
            ProtectionLog.record(
                ProtectionEvent("Analyzed: $name", "Signature database · no match · clean", false, System.currentTimeMillis()),
                threat = false
            )
        }
    }

    private fun notifyThreat(context: Context, appName: String, signature: String) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(CHANNEL_ID, "Threat alerts", NotificationManager.IMPORTANCE_HIGH)
            context.getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle("Threat detected: $appName")
            .setContentText("Matched signature $signature. Review and remove it.")
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            context.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        ) {
            NotificationManagerCompat.from(context).notify(appName.hashCode(), notification)
        }
    }

    companion object {
        private const val CHANNEL_ID = "sentinel_threats"
    }
}
