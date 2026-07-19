package com.sentinel.antivirus.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.sentinel.antivirus.data.ScanTrigger

/**
 * Real-time protection trigger: fires on every new/replaced package install
 * and schedules durable background analysis. Registered dynamically by
 * [ProtectionService] because
 * PACKAGE_ADDED is not deliverable to manifest receivers on modern Android.
 */
class PackageInstallReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val pkg = intent.data?.schemeSpecificPart ?: return
        if (pkg == context.packageName) return

        val trigger = when (intent.action) {
            Intent.ACTION_PACKAGE_ADDED -> {
                // An update emits PACKAGE_ADDED(replacing=true) and then
                // PACKAGE_REPLACED. Waiting for the latter avoids duplicate jobs.
                if (intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return
                ScanTrigger.PACKAGE_INSTALLED
            }
            Intent.ACTION_PACKAGE_REPLACED -> ScanTrigger.PACKAGE_UPDATED
            else -> return
        }

        PackageScanJobService.schedule(context, pkg, trigger)
    }
}
