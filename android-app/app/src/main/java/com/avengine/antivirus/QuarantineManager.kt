package com.avengine.antivirus

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.ActivityCompat
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.documentfile.provider.DocumentFile
import com.avengine.antivirus.model.ScanMatch
import java.io.File

/**
 * Copies a matched file into the app's private storage (out of the shared folder) and removes
 * the original via its SAF document, then fires a notification. Encryption-at-rest for the
 * quarantine directory is a stretch goal, not implemented here.
 */
class QuarantineManager(private val context: Context) {

    private val quarantineDir: File by lazy {
        File(context.filesDir, "quarantine").apply { mkdirs() }
    }

    fun quarantine(match: ScanMatch): File? {
        val destination = File(quarantineDir, "${System.currentTimeMillis()}_${match.fileName}")

        val copied = context.contentResolver.openInputStream(match.documentUri)?.use { input ->
            destination.outputStream().use { output -> input.copyTo(output) }
            true
        } ?: false

        if (!copied) return null

        DocumentFile.fromSingleUri(context, match.documentUri)?.delete()
        notify(match)
        return destination
    }

    private fun notify(match: ScanMatch) {
        ensureChannel()

        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("Threat quarantined")
            .setContentText("${match.signature.name} found in ${match.fileName}")
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            ActivityCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED
        ) {
            NotificationManagerCompat.from(context).notify(match.fileName.hashCode(), notification)
        }
    }

    private fun ensureChannel() {
        val channel = NotificationChannel(
            CHANNEL_ID, "Threat Detections", NotificationManager.IMPORTANCE_HIGH
        )
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(channel)
    }

    companion object {
        private const val CHANNEL_ID = "avengine_threats"
    }
}
