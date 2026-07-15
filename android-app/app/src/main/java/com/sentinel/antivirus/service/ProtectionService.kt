package com.sentinel.antivirus.service

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.graphics.Color
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.sentinel.antivirus.MainActivity
import com.sentinel.antivirus.R

/**
 * Keeps Sentinel's real-time protection alive as a foreground service and shows
 * the persistent "Protection active" notification while it runs.
 */
class ProtectionService : Service() {

    private var installReceiver: PackageInstallReceiver? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        createChannel()
        registerInstallReceiver()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        ServiceCompat.startForeground(
            this,
            NOTIF_ID,
            buildNotification(),
            if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0
        )
        return START_STICKY
    }

    override fun onDestroy() {
        installReceiver?.let { runCatching { unregisterReceiver(it) } }
        installReceiver = null
        super.onDestroy()
    }

    /** Real-time install monitoring: PACKAGE_ADDED is only delivered to a
     *  runtime-registered receiver on modern Android, so we register here. */
    private fun registerInstallReceiver() {
        val receiver = PackageInstallReceiver()
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addDataScheme("package")
        }
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(receiver, filter, Context.RECEIVER_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            registerReceiver(receiver, filter)
        }
        installReceiver = receiver
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Real-time protection",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Ongoing status of Sentinel real-time protection"
                setShowBadge(false)
            }
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    private fun buildNotification(): android.app.Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pi = PendingIntent.getActivity(
            this, 0, openIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setColor(Color.parseColor("#34D399"))
            .setColorized(true)
            .setContentTitle("Protection active")
            // Only install monitoring runs continuously. Permission and
            // behavior analysis happen during an on-demand scan, so claiming
            // them here would overstate what is actually running.
            .setContentText("Checking every new app you install")
            .setStyle(
                NotificationCompat.BigTextStyle()
                    .bigText("Sentinel hashes each newly installed app and checks it against the signature database. Run a scan to also review permissions and foreground services.")
            )
            .setOngoing(true)
            .setShowWhen(false)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setContentIntent(pi)
            .addAction(R.drawable.ic_nav_shield, "Open dashboard", pi)
            .build()
    }

    companion object {
        private const val CHANNEL_ID = "sentinel_protection"
        private const val NOTIF_ID = 1001

        fun start(ctx: Context) {
            ContextCompat.startForegroundService(ctx, Intent(ctx, ProtectionService::class.java))
        }

        fun stop(ctx: Context) {
            ctx.stopService(Intent(ctx, ProtectionService::class.java))
        }
    }
}
