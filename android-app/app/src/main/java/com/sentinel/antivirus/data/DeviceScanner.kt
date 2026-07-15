package com.sentinel.antivirus.data

import java.io.File

/** Result of one full-device signature scan. */
data class ScanSummary(val scanned: Int, val matches: Int, val errors: Int)

object DeviceScanner {

    /**
     * Hash every installed app's APK and match it against [SignatureDb],
     * updating each [AppInfo]'s `sig` and `sha256` in place so the whole UI
     * reflects the results. Blocking — run on a background thread;
     * [onProgress] fires before each app is hashed.
     */
    fun run(onProgress: (index: Int, total: Int, app: AppInfo) -> Unit): ScanSummary {
        val apps = AppCatalog.apps
        var matches = 0
        var errors = 0
        apps.forEachIndexed { i, app ->
            onProgress(i, apps.size, app)
            val path = app.srcDir ?: return@forEachIndexed
            try {
                val hashes = Hashing.hash(File(path))
                app.sha256 = hashes.sha256
                app.sig = SignatureDb.match(hashes.md5, hashes.sha256)
                if (app.sig != null) matches++
            } catch (_: Exception) {
                errors++
            }
        }
        return ScanSummary(apps.size, matches, errors)
    }
}
