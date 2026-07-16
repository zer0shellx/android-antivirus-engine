package com.sentinel.antivirus.data

import android.content.Context
import android.content.pm.ApplicationInfo
import com.sentinel.antivirus.network.VtResult

/** A real installed application discovered through PackageManager. */
data class InstalledApp(
    val name: String,
    val pkg: String,
    val sourceDir: String,
    val system: Boolean,
    val versionName: String,
    val installer: String
) {
    val letter: String get() = name.take(1).uppercase()
}

/** In-memory cache so signatures and VirusTotal verdicts survive re-navigation. */
object VtCache {
    val hashes = HashMap<String, String>()      // pkg -> sha256
    val results = HashMap<String, VtResult>()    // pkg -> last VirusTotal result
}

object InstalledApps {

    /** All installed packages, user apps first, alphabetised. */
    fun list(ctx: Context): List<InstalledApp> {
        val pm = ctx.packageManager
        @Suppress("DEPRECATION")
        val pkgs = pm.getInstalledPackages(0)
        return pkgs.mapNotNull { pi ->
            val ai: ApplicationInfo = pi.applicationInfo ?: return@mapNotNull null
            val src = ai.sourceDir ?: return@mapNotNull null
            val name = runCatching { pm.getApplicationLabel(ai).toString() }.getOrDefault(pi.packageName)
            val system = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val installer = runCatching {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(pi.packageName)
            }.getOrNull() ?: "Unknown"
            InstalledApp(
                name = name,
                pkg = pi.packageName,
                sourceDir = src,
                system = system,
                versionName = pi.versionName ?: "?",
                installer = installer
            )
        }.sortedWith(compareBy({ it.system }, { it.name.lowercase() }))
    }
}
