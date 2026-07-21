package com.sentinel.antivirus.data

/**
 * Static sample dataset mirroring the reference prototype. In a production
 * build this layer would be backed by PackageManager + Room; the analyzers and
 * scoring engine are written against this same model.
 *
 * Detection uses the repo's real signature database (see [signatureDbVersion]
 * / [signatureDb]). Sample apps below carry a [SigMatch] when their file hash
 * "matches" one of those definitions.
 */
object SampleData {

    /**
     * Version of the compiled-in fallback set below. Deliberately lower than
     * the generated bundle's version so `assets/signatures.json` always wins
     * in [SignatureDb.load].
     */
    const val signatureDbVersion = 2

    /**
     * Last-resort fallback definitions, used only when both the synced and
     * bundled `signatures.json` fail to load. This is the curated subset of
     * `signatures/signatures.yaml` (EICAR + demo entries) -- NOT the full
     * database, which carries ~13k imported hashes and lives in the generated
     * bundle. Safe TEST signatures only.
     */
    val signatureDb = listOf(
        Signature("44d88612fea8a8f36de82e1278abb02f", "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "EICAR-Test-File", "test", "info"),
        Signature("dummy-md5-demo-trojan-0000000000", "dummy-0000000000000000000000000000000000000000000000000000trojan", "Demo-Trojan-Generic", "trojan", "high"),
        Signature("dummy-md5-demo-pua-00000000000000", "dummy-000000000000000000000000000000000000000000000000000pua-app", "Demo-PUA-Adware", "pua", "low"),
        Signature("dummy-md5-demo-spyware-000000000", "dummy-000000000000000000000000000000000000000000000000000spyware", "Demo-Spyware-Generic", "spyware", "medium")
    )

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
        Weight("Package installer abuse", 18) { it.perms.contains("Package Install") },
        Weight("Notification listener abuse", 10) { it.perms.contains("Notification Listener") },
        Weight("Excessive dangerous permissions", 12) {
            it.perms.count { p -> DANGEROUS.contains(p) } >= 4
        },
        Weight("Unknown / sideloaded installer", 12) { it.installer == "Unknown source" },
        // Untrusted provenance *and* a system-level capability (overlay, silent
        // install, accessibility, notification access) is the overlay-/dropper-
        // trojan profile — the combination is far riskier than either alone.
        Weight("Sideloaded app with high-privilege capability", 25) {
            it.installer == "Unknown source" && it.perms.any { p -> SPECIAL.contains(p) }
        },
        Weight("Suspicious exported components", 8) { it.services.any { s -> s.exported } },
        Weight("Signature database match", 30) { it.sig != null }
    )

    val apps: List<AppInfo> = listOf(
        AppInfo(
            "gbank", "GBank Mobile", "com.gbank.mobile", "8.2.1", "12 Mar 2025", "2 Jul 2026",
            "Play Store", false, 34, 26, "62 MB", 0xFF1D4ED8,
            listOf("Camera", "Location", "SMS", "Contacts", "Storage", "Phone"),
            listOf(ServiceInfo("SyncService", "dataSync", false, listOf("Storage"))),
            null
        ),
        AppInfo(
            "calc", "Calculator Pro", "com.calc.pro.free", "3.0.7", "28 Jun 2026", "28 Jun 2026",
            "Unknown source", false, 28, 21, "14 MB", 0xFFB45309,
            listOf("Camera", "Microphone", "Accessibility", "Overlay"),
            listOf(ServiceInfo("BackgroundCapture", "camera + microphone", true, listOf("Camera", "Microphone"), true)),
            SigMatch("Demo-Spyware-Generic", "spyware", "medium", "sha256")
        ),
        AppInfo(
            "torch", "QuickTorch Flashlight", "com.quick.torch", "5.1.0", "19 Jun 2026", "19 Jun 2026",
            "Unknown source", false, 26, 19, "9 MB", 0xFFA16207,
            listOf("Location", "Accessibility", "Overlay", "Storage"),
            listOf(ServiceInfo("LocationTracker", "location", true, listOf("Location"), true)),
            SigMatch("Demo-Spyware-Generic", "spyware", "medium", "sha256")
        ),
        AppInfo(
            "cleanmaster", "CleanMaster Booster", "com.cm.booster", "12.4.2", "8 May 2026", "1 Jul 2026",
            "Unknown source", false, 29, 21, "44 MB", 0xFFBE123C,
            listOf("Accessibility", "Overlay", "Package Install", "Notification Listener", "Storage"),
            listOf(ServiceInfo("BoostFgService", "specialUse", true, listOf("Package Install"), true)),
            SigMatch("Demo-PUA-Adware", "pua", "low", "md5")
        ),
        AppInfo(
            "tvremote", "TV Remote Control", "com.tv.remote.ctl", "2.2.9", "2 Jul 2026", "2 Jul 2026",
            "Unknown source", false, 27, 21, "11 MB", 0xFF7C3AED,
            listOf("Accessibility", "Overlay", "Notification Listener", "Contacts"),
            listOf(ServiceInfo("RemoteBridge", "connectedDevice", true, listOf("Accessibility"), true)),
            SigMatch("Demo-Trojan-Generic", "trojan", "high", "sha256")
        ),
        AppInfo(
            "pdf", "PDF Reader Free", "com.pdf.reader.free", "6.0.1", "14 Apr 2026", "20 Jun 2026",
            "Unknown source", false, 31, 23, "28 MB", 0xFF0891B2,
            listOf("Storage", "Overlay"),
            emptyList(),
            SigMatch("Demo-PUA-Adware", "pua", "low", "sha256")
        ),
        AppInfo(
            "spotify", "Spotify", "com.spotify.music", "8.9.5", "3 Jan 2025", "5 Jul 2026",
            "Play Store", false, 34, 26, "118 MB", 0xFF15803D,
            listOf("Microphone", "Storage", "Bluetooth"),
            emptyList(), null
        ),
        AppInfo(
            "whatsapp", "WhatsApp", "com.whatsapp", "2.26.4", "3 Jan 2025", "6 Jul 2026",
            "Play Store", false, 34, 26, "96 MB", 0xFF166534,
            listOf("Camera", "Microphone", "Contacts", "Location"),
            emptyList(), null
        ),
        AppInfo(
            "chrome", "Chrome", "com.android.chrome", "126.0", "System", "4 Jul 2026",
            "System", true, 34, 26, "210 MB", 0xFF334155,
            listOf("Location", "Storage", "Microphone"),
            emptyList(), null
        )
    )
}
