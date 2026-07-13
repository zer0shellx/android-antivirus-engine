package com.sentinel.antivirus.data

/**
 * Static sample dataset mirroring the reference prototype. In a production
 * build this layer would be backed by PackageManager + Room + VirusTotal;
 * the analyzers and scoring engine are written against this same model.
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
        Weight("VirusTotal detections", 20) { it.vt.m > 0 }
    )

    val apps: List<AppInfo> = listOf(
        AppInfo(
            "gbank", "GBank Mobile", "com.gbank.mobile", "8.2.1", "12 Mar 2025", "2 Jul 2026",
            "Play Store", false, 34, 26, "62 MB", 0xFF1D4ED8,
            listOf("Camera", "Location", "SMS", "Contacts", "Storage", "Phone"),
            listOf(ServiceInfo("SyncService", "dataSync", false, listOf("Storage"))),
            emptyList(), Vt(0, 0)
        ),
        AppInfo(
            "calc", "Calculator Pro", "com.calc.pro.free", "3.0.7", "28 Jun 2026", "28 Jun 2026",
            "Unknown source", false, 28, 21, "14 MB", 0xFFB45309,
            listOf("Camera", "Microphone", "Accessibility", "Overlay"),
            listOf(ServiceInfo("BackgroundCapture", "camera + microphone", true, listOf("Camera", "Microphone"), true)),
            listOf(
                "BitDefender" to "Android.Trojan.Spy",
                "ESET" to "Spy.Agent.CAL",
                "Kaspersky" to "HEUR:Trojan-Spy",
                "Avast" to "clean"
            ),
            Vt(3, 1)
        ),
        AppInfo(
            "torch", "QuickTorch Flashlight", "com.quick.torch", "5.1.0", "19 Jun 2026", "19 Jun 2026",
            "Unknown source", false, 26, 19, "9 MB", 0xFFA16207,
            listOf("Location", "Accessibility", "Overlay", "Storage"),
            listOf(ServiceInfo("LocationTracker", "location", true, listOf("Location"), true)),
            listOf(
                "ESET" to "Android/Spy.Agent",
                "DrWeb" to "clean",
                "Sophos" to "Andr/Spy-AB"
            ),
            Vt(1, 2)
        ),
        AppInfo(
            "cleanmaster", "CleanMaster Booster", "com.cm.booster", "12.4.2", "8 May 2026", "1 Jul 2026",
            "Unknown source", false, 29, 21, "44 MB", 0xFFBE123C,
            listOf("Accessibility", "Overlay", "Package Install", "Notification Listener", "Storage"),
            listOf(ServiceInfo("BoostFgService", "specialUse", true, listOf("Package Install"), true)),
            listOf(
                "BitDefender" to "Android.Riskware",
                "Kaspersky" to "not-a-virus:HEUR",
                "McAfee" to "Artemis",
                "ESET" to "PUA"
            ),
            Vt(5, 2)
        ),
        AppInfo(
            "tvremote", "TV Remote Control", "com.tv.remote.ctl", "2.2.9", "2 Jul 2026", "2 Jul 2026",
            "Unknown source", false, 27, 21, "11 MB", 0xFF7C3AED,
            listOf("Accessibility", "Overlay", "Notification Listener", "Contacts"),
            listOf(ServiceInfo("RemoteBridge", "connectedDevice", true, listOf("Accessibility"), true)),
            listOf(
                "BitDefender" to "Android.Trojan.Banker",
                "ESET" to "Banker.CAV",
                "Kaspersky" to "Trojan-Banker",
                "Avast" to "Evo-gen"
            ),
            Vt(7, 1)
        ),
        AppInfo(
            "pdf", "PDF Reader Free", "com.pdf.reader.free", "6.0.1", "14 Apr 2026", "20 Jun 2026",
            "Unknown source", false, 31, 23, "28 MB", 0xFF0891B2,
            listOf("Storage", "Overlay"),
            emptyList(),
            listOf("ESET" to "PUA.Adware", "Sophos" to "clean"),
            Vt(2, 0)
        ),
        AppInfo(
            "spotify", "Spotify", "com.spotify.music", "8.9.5", "3 Jan 2025", "5 Jul 2026",
            "Play Store", false, 34, 26, "118 MB", 0xFF15803D,
            listOf("Microphone", "Storage", "Bluetooth"),
            emptyList(), emptyList(), Vt(0, 0)
        ),
        AppInfo(
            "whatsapp", "WhatsApp", "com.whatsapp", "2.26.4", "3 Jan 2025", "6 Jul 2026",
            "Play Store", false, 34, 26, "96 MB", 0xFF166534,
            listOf("Camera", "Microphone", "Contacts", "Location"),
            emptyList(), emptyList(), Vt(0, 0)
        ),
        AppInfo(
            "chrome", "Chrome", "com.android.chrome", "126.0", "System", "4 Jul 2026",
            "System", true, 34, 26, "210 MB", 0xFF334155,
            listOf("Location", "Storage", "Microphone"),
            emptyList(), emptyList(), Vt(0, 0)
        )
    )
}
