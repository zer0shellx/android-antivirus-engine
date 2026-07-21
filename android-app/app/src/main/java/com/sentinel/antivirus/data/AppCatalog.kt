package com.sentinel.antivirus.data

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * The app list shown throughout the UI. Populated from [PackageManager] at
 * startup; falls back to [SampleData.apps] if device enumeration fails (or in
 * previews/tests where no context has been provided).
 */
object AppCatalog {

    var apps: List<AppInfo> = SampleData.apps
        private set

    /** True once [load] has successfully replaced the sample data. */
    var loadedFromDevice = false
        private set

    /**
     * True when enumeration was attempted and failed, leaving the sample list
     * on screen. Screens must say so rather than present demo apps as if they
     * were really installed.
     */
    var enumerationFailed = false
        private set

    private val DATE_FMT = SimpleDateFormat("d MMM yyyy", Locale.US)

    private val ICON_COLORS = longArrayOf(
        0xFF1D4ED8, 0xFFB45309, 0xFFA16207, 0xFFBE123C, 0xFF7C3AED,
        0xFF0891B2, 0xFF15803D, 0xFF166534, 0xFF334155, 0xFF9333EA
    )

    /**
     * Android permission constant -> the friendly names used by the engine.
     * Shared with the offline ML feature dump via [PermissionVocabulary] so the
     * device and the training harness cannot drift apart.
     */
    private val PERM_MAP = PermissionVocabulary.PERM_MAP

    /**
     * Appop capabilities whose risk lies in being *declared*, not in a runtime
     * grant. Overlay and Package-Install are toggled from a Settings screen, not
     * the normal runtime prompt, so their GRANTED bit is usually 0 even though
     * the app ships the ability and can activate it at will. A scanner has to
     * surface that capability; runtime permissions (Camera, Location, ...) stay
     * grant-gated so a revoke in Settings still clears them.
     */
    private val DECLARED_CAPABILITIES = setOf("Overlay", "Package Install")

    /** Installer package -> store label. Anything else is untrusted provenance. */
    private val KNOWN_STORES = mapOf(
        "com.android.vending" to "Play Store",
        "com.huawei.appmarket" to "AppGallery",
        "com.amazon.venezia" to "Amazon Appstore",
        "com.sec.android.app.samsungapps" to "Galaxy Store",
        "com.xiaomi.market" to "Mi Store",
        "com.xiaomi.mipicks" to "Mi Store",
        "com.heytap.market" to "App Market",
        "com.oppo.market" to "App Market"
    )

    /**
     * Android permission constants mapped to the friendly names rules and the UI
     * are written against.
     *
     * Exposed so a picked APK is judged by exactly the same vocabulary as an
     * installed one — a heuristic asking for "SMS" must mean the same thing in
     * both places, or the two scan paths would silently disagree.
     */
    fun friendlyPermissions(requested: Array<String>?): List<String> =
        requested.orEmpty().mapNotNull { PERM_MAP[it] }.distinct()

    fun load(ctx: Context) {
        try {
            val pm = ctx.packageManager
            val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES
            val packages = if (Build.VERSION.SDK_INT >= 33) {
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledPackages(flags)
            }

            val loaded = packages
                .filter { it.applicationInfo != null && isRelevant(pm, it) }
                .map { toAppInfo(pm, it) }

            if (loaded.isNotEmpty()) {
                apps = loaded
                loadedFromDevice = true
                enumerationFailed = false
                return
            }
            fallBackToSamples()
        } catch (_: Exception) {
            fallBackToSamples()
        }
    }

    /**
     * Return fresh metadata for one installed package and update the shared
     * catalog. A package event can arrive before the UI has ever loaded, so the
     * first call performs normal device enumeration rather than replacing the
     * catalog with a one-item list.
     */
    @Synchronized
    fun refreshPackage(ctx: Context, packageName: String): AppInfo? {
        if (!loadedFromDevice) load(ctx)

        val pm = ctx.packageManager
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES
        val pkg = try {
            if (Build.VERSION.SDK_INT >= 33) {
                pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(flags.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, flags)
            }
        } catch (_: Exception) {
            return null
        }
        if (pkg.applicationInfo == null || !isRelevant(pm, pkg)) return null

        val fresh = toAppInfo(pm, pkg)
        val current = if (loadedFromDevice) apps else emptyList()
        apps = if (current.any { it.pkg == packageName }) {
            current.map { if (it.pkg == packageName) fresh else it }
        } else {
            current + fresh
        }
        loadedFromDevice = true
        enumerationFailed = false
        return fresh
    }

    /**
     * Enumeration failed, so the UI stays functional on sample data — but with
     * every [SigMatch] stripped. The samples carry demo matches for previews,
     * and showing those on a real device would claim a threat in an app that
     * was never scanned (and that isn't even installed). A signature match must
     * only ever come from a real scan.
     */
    private fun fallBackToSamples() {
        apps = SampleData.apps.map { it.copy(sig = null) }
        loadedFromDevice = false
        enumerationFailed = true
    }

    /** User-facing apps only: launchable, or user-installed without a launcher. */
    private fun isRelevant(pm: PackageManager, pkg: PackageInfo): Boolean {
        val app = pkg.applicationInfo ?: return false
        val system = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0
        if (!system) return true
        return pm.getLaunchIntentForPackage(pkg.packageName) != null
    }

    private fun toAppInfo(pm: PackageManager, pkg: PackageInfo): AppInfo {
        val app = pkg.applicationInfo!!
        val system = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0

        val perms = buildList {
            // Runtime permissions count only when actually GRANTED — the manifest
            // is a wish list, requestedPermissionsFlags carries the live grant, so
            // a permission revoked in Settings drops out on the next reload.
            // Appop capabilities ([DECLARED_CAPABILITIES]) count when declared,
            // since their risk is shipping the ability, not the runtime toggle.
            val requested = pkg.requestedPermissions
            val flags = pkg.requestedPermissionsFlags
            if (requested != null) {
                for (i in requested.indices) {
                    val friendly = PERM_MAP[requested[i]] ?: continue
                    val granted = flags != null && i < flags.size &&
                        (flags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
                    if (granted || friendly in DECLARED_CAPABILITIES) add(friendly)
                }
            }
            pkg.services?.forEach { svc ->
                PermissionVocabulary.SERVICE_BIND_PERMISSIONS[svc.permission]?.let(::add)
            }
        }.distinct()

        // Only surface services that matter to the analyzers: exported ones and
        // real foreground services — not every internal component.
        val services = pkg.services.orEmpty()
            .filter { svc ->
                val fgs = if (Build.VERSION.SDK_INT >= 29) svc.foregroundServiceType != 0 else false
                svc.exported || fgs
            }
            .take(8)
            .map { svc ->
                val required = svc.permission?.substringAfterLast('.')?.let { listOf(it) } ?: emptyList()
                ServiceInfo(
                    name = svc.name.substringAfterLast('.'),
                    type = serviceType(svc),
                    exported = svc.exported,
                    perms = required,
                    // Exported and not protected by any permission = open attack surface.
                    flag = svc.exported && svc.permission == null
                )
            }

        val sizeMb = try {
            File(app.sourceDir).length() / (1024.0 * 1024.0)
        } catch (_: Exception) {
            0.0
        }

        return AppInfo(
            id = pkg.packageName,
            name = app.loadLabel(pm).toString(),
            pkg = pkg.packageName,
            ver = pkg.versionName ?: "?",
            installed = if (system) "System" else DATE_FMT.format(Date(pkg.firstInstallTime)),
            updated = DATE_FMT.format(Date(pkg.lastUpdateTime)),
            installer = installerLabel(pm, pkg.packageName, system),
            system = system,
            target = app.targetSdkVersion,
            min = app.minSdkVersion,
            size = if (sizeMb >= 1) "${sizeMb.toInt()} MB" else "<1 MB",
            iconBg = ICON_COLORS[(pkg.packageName.hashCode() and 0x7FFFFFFF) % ICON_COLORS.size],
            perms = perms,
            services = services,
            sig = null,
            srcDir = app.sourceDir,
            // Null on a single-APK install, and on every install before Android
            // 5.0 -- treated as "no splits" either way.
            splitDirs = app.splitSourceDirs?.toList().orEmpty()
        )
    }

    private fun serviceType(svc: android.content.pm.ServiceInfo): String {
        if (Build.VERSION.SDK_INT < 29 || svc.foregroundServiceType == 0) return "service"
        val types = mutableListOf<String>()
        val t = svc.foregroundServiceType
        if (t and android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC != 0) types.add("dataSync")
        if (t and android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK != 0) types.add("mediaPlayback")
        if (t and android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION != 0) types.add("location")
        if (t and android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA != 0) types.add("camera")
        if (t and android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE != 0) types.add("microphone")
        if (t and android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE != 0) types.add("connectedDevice")
        if (Build.VERSION.SDK_INT >= 34 && t and android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE != 0) types.add("specialUse")
        return if (types.isEmpty()) "foreground" else types.joinToString(" + ")
    }

    private fun installerLabel(pm: PackageManager, pkgName: String, system: Boolean): String {
        val installer = try {
            if (Build.VERSION.SDK_INT >= 30) {
                pm.getInstallSourceInfo(pkgName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(pkgName)
            }
        } catch (_: Exception) {
            null
        }
        // A recognised app store is trusted provenance. Everything else — the
        // system package installer (tap-to-install an APK), adb, another app, or
        // no recorded installer — is a sideload, so it must read as "Unknown
        // source" rather than parading its installer package name as if legit.
        KNOWN_STORES[installer]?.let { return it }
        return if (system) "System" else "Unknown source"
    }
}
