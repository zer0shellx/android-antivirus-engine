package com.sentinel.antivirus.data

import android.content.Intent
import android.net.Uri
import android.provider.Settings

/**
 * Turns a detected threat into an action the user can take.
 *
 * The honest limit first: on a normal, unrooted Android a security app **cannot**
 * silently uninstall or disable another app -- the platform forbids it, and no
 * permission grants it. What it can do is take the user straight to the system's
 * own uninstall or app-settings screen for the offending package, one tap from
 * removing or force-stopping it. That is the real remediation path for a consumer
 * device, and it is what these intents do. Silent isolation is available only to
 * a device-owner/MDM deployment, which is a different install profile and noted,
 * not pretended.
 *
 * Intent construction only, so the caller (a notification action, a button on the
 * threat screen) decides when to launch it.
 */
object Remediation {

    /**
     * The system uninstall dialog for [packageName].
     *
     * `ACTION_DELETE` on a `package:` URI is the supported way for an app to ask
     * the OS to remove another; the user confirms on the system screen, which is
     * exactly the consent that keeps this from being a weapon.
     */
    fun uninstallIntent(packageName: String): Intent =
        Intent(Intent.ACTION_DELETE, Uri.fromParts("package", packageName, null)).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }

    /**
     * The system app-details screen for [packageName].
     *
     * From here the user can force-stop the app (isolate it now), revoke its
     * permissions, or disable it -- the disable path for an app that cannot be
     * uninstalled because it came preloaded.
     */
    fun appSettingsIntent(packageName: String): Intent =
        Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.fromParts("package", packageName, null)
        ).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
}
