package com.sentinel.antivirus.service

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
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

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        createChannel()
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
            .setContentText("Monitoring installs, permissions & behavior")
            .setStyle(
                NotificationCompat.BigTextStyle()
                    .bigText("Sentinel is watching for accessibility abuse, risky foreground services and sideloaded installs in real time.")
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
