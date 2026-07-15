package com.sentinel.antivirus.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.sentinel.antivirus.core.Prefs

/**
 * Restores protection after a reboot.
 *
 * Without this, [ProtectionService] only ever started from `MainActivity`, so a
 * restart left real-time protection silently off until the user happened to open
 * the app — while the Protection screen, once opened, would still read
 * "Protection active" from saved preferences. A reboot is exactly when a user is
 * least likely to reopen an antivirus and most likely to assume it is running.
 *
 * Registered in the manifest rather than at runtime: a runtime receiver dies
 * with its process, which is the very thing we are recovering from.
 */
class BootReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action !in HANDLED_ACTIONS) return

        Prefs.init(context)

        // Only resume what the user actually had switched on.
        if (Prefs.protectionOn) {
            ProtectionService.start(context)
        }

        // setPersisted(true) should survive a reboot on its own, but
        // rescheduling is cheap and idempotent, and a missed sync means stale
        // definitions with nothing on screen to say so.
        SignatureSyncJob.schedule(context)
    }

    private companion object {
        val HANDLED_ACTIONS = setOf(
            Intent.ACTION_BOOT_COMPLETED,
            // Sent instead of BOOT_COMPLETED to apps that were force-stopped or
            // installed while the device was off, and after an app update.
            Intent.ACTION_MY_PACKAGE_REPLACED,
            "android.intent.action.QUICKBOOT_POWERON"
        )
    }
}
