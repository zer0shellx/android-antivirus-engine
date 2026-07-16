package com.sentinel.antivirus.data

import com.sentinel.antivirus.network.VtResult

/**
 * Permission taxonomy and the weighted behavior indicators used by the risk
 * engine. There is no sample app data any more — every screen runs on the real
 * installed-app inventory built by [AppRepository].
 */
object SampleData {

    val DANGEROUS = listOf("Camera", "Microphone", "Location", "SMS", "Contacts", "Storage", "Phone")
    val SPECIAL = listOf("Accessibility", "Overlay", "Notification Listener", "Package Install")

    val PERM_DESC = mapOf(
        "Camera" to "Capture photos and video",
        "Microphone" to "Record audio",
        "Location" to "Access precise location",
        "SMS" to "Read and send text messages",
        "Contacts" to "Read your contacts",
        "Storage" to "Read/write files",
        "Phone" to "Read phone state & calls",
        "Bluetooth" to "Connect to nearby devices",
        "Accessibility" to "Control the screen & input",
        "Overlay" to "Draw over other apps",
        "Notification Listener" to "Read all notifications",
        "Package Install" to "Install other apps"
    )

    /** Order used when tallying permission usage across all apps. */
    val PERM_ORDER = listOf(
        "Storage", "Location", "Camera", "Microphone", "Contacts", "SMS",
        "Phone", "Bluetooth", "Accessibility", "Overlay", "Notification Listener", "Package Install"
    )

    val WEIGHTS = listOf(
        Weight("Accessibility service abuse", 25) { it.perms.contains("Accessibility") },
        Weight("Screen overlay abuse", 15) { it.perms.contains("Overlay") },
        Weight("Package installer abuse", 15) { it.perms.contains("Package Install") },
        Weight("Notification listener abuse", 10) { it.perms.contains("Notification Listener") },
        Weight("Excessive dangerous permissions", 12) {
            it.perms.count { p -> DANGEROUS.contains(p) } >= 4
        },
        Weight("Unknown / sideloaded installer", 12) { it.installer == "Unknown source" },
        Weight("Suspicious exported components", 8) { it.services.any { s -> s.exported } },
        Weight("VirusTotal detections", 20) {
            (VtCache.results[it.pkg] as? VtResult.Report)?.malicious?.let { m -> m > 0 } ?: false
        }
    )
}
