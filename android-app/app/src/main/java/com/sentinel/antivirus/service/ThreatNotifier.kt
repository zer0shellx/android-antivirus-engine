package com.sentinel.antivirus.service

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import com.sentinel.antivirus.MainActivity
import com.sentinel.antivirus.R
import com.sentinel.antivirus.data.deep.ScanVerdict
import com.sentinel.antivirus.data.deep.Verdict

/**
 * Raises threat notifications, from wherever a detection happens — a new
 * install, or a signature update that flags something already on the device.
 *
 * Shared so both paths word it the same way. Nothing here claims a threat was
 * blocked: by the time we can see it, it is installed and able to run.
 */
object ThreatNotifier {

    private const val CHANNEL_ID = "sentinel_threats"
    private const val RESULT_CHANNEL_ID = "sentinel_scan_results"

    /**
     * The verdict for a freshly installed app — shown for EVERY install so the
     * user always gets an answer, not just when something is wrong. Threats go
     * to the high-priority channel; clean/suspicious results to a quiet one so a
     * safe install doesn't buzz the phone.
     */
    fun notifyInstallResult(context: Context, appName: String, verdict: ScanVerdict) {
        val reason = verdict.reasons.firstOrNull()
        when (verdict.verdict) {
            Verdict.MALICIOUS ->
                notifyThreat(context, appName, verdict.signature?.name ?: "a known threat", "Detected right after install.")
            Verdict.HIGH_RISK ->
                result(context, appName, "High-risk app installed", reason ?: "Multiple risk indicators in its code.", threat = true)
            Verdict.SUSPICIOUS ->
                result(context, appName, "Suspicious app installed", reason ?: "Some risky traits — review it.", threat = false)
            Verdict.CLEAN ->
                result(context, appName, "Scanned — no threats found", "No signature match and no risky behaviour.", threat = false)
            Verdict.UNKNOWN ->
                result(context, appName, "Could not scan", "This app was NOT checked — treat with caution.", threat = false)
        }
    }

    private fun result(context: Context, appName: String, title: String, text: String, threat: Boolean) {
        val channel = if (threat) { ensureChannel(context); CHANNEL_ID } else { ensureResultChannel(context); RESULT_CHANNEL_ID }
        val notification = NotificationCompat.Builder(context, channel)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle("$title: $appName")
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setPriority(if (threat) NotificationCompat.PRIORITY_HIGH else NotificationCompat.PRIORITY_LOW)
            .setAutoCancel(true)
            .setContentIntent(openApp(context))
            .build()
        post(context, appName.hashCode(), notification)
    }

    private fun ensureResultChannel(context: Context) {
        val channel = NotificationChannel(
            RESULT_CHANNEL_ID,
            "Scan results",
            NotificationManager.IMPORTANCE_LOW
        ).apply { description = "Result of scanning newly installed apps" }
        context.getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
    }

    /** One detected app. [reason] says why we are only telling them now. */
    fun notifyThreat(context: Context, appName: String, signature: String, reason: String? = null) {
        ensureChannel(context)

        val text = buildString {
            append("Matched signature $signature.")
            reason?.let { append(" $it") }
            append(" Review and remove it.")
        }

        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle("Threat detected: $appName")
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .setContentIntent(openApp(context))
            .build()

        post(context, appName.hashCode(), notification)
    }

    /**
     * Several apps flagged at once by new definitions. One summary rather than a
     * burst of notifications the user will swipe away without reading.
     */
    fun notifyNewDetections(context: Context, names: List<String>) {
        if (names.isEmpty()) return
        if (names.size == 1) {
            notifyThreat(context, names.first(), "updated definitions", "Found by a signature update.")
            return
        }

        ensureChannel(context)
        val text = "New definitions flagged: ${names.joinToString(", ")}. Review and remove them."
        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle("${names.size} threats detected")
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .setContentIntent(openApp(context))
            .build()

        post(context, SUMMARY_ID, notification)
    }

    private fun openApp(context: Context): PendingIntent = PendingIntent.getActivity(
        context,
        0,
        Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        },
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
    )

    private fun ensureChannel(context: Context) {
        // Channels are mandatory from API 26; minSdk is 28, so no guard.
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Threat alerts",
            NotificationManager.IMPORTANCE_HIGH
        )
        context.getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
    }

    private fun post(context: Context, id: Int, notification: android.app.Notification) {
        val granted = Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            context.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED
        if (granted) {
            runCatching { NotificationManagerCompat.from(context).notify(id, notification) }
        }
    }

    private const val SUMMARY_ID = 3001
}
