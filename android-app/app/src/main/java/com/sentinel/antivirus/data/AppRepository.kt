package com.sentinel.antivirus.data

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Builds the live installed-app inventory from PackageManager. Every screen and
 * the risk engine read from [apps]; there is no mock data.
 */
object AppRepository {

    @Volatile
    var apps: List<AppInfo> = emptyList()
        private set

    @Volatile
    var loaded: Boolean = false
        private set

    suspend fun ensureLoaded(ctx: Context) {
        if (!loaded) reload(ctx)
    }

    suspend fun reload(ctx: Context) {
        apps = withContext(Dispatchers.IO) { runCatching { build(ctx) }.getOrDefault(emptyList()) }
        loaded = true
    }

    private val dateFmt = SimpleDateFormat("dd MMM yyyy", Locale.US)
    private val palette = listOf(
        0xFF1D4ED8L, 0xFF7C3AEDL, 0xFF0891B2L, 0xFF15803DL,
        0xFFB45309L, 0xFFBE123CL, 0xFF334155L, 0xFF0E7490L
    )

    private fun build(ctx: Context): List<AppInfo> {
        val pm = ctx.packageManager
        @Suppress("DEPRECATION")
        val pkgs = runCatching {
            pm.getInstalledPackages(PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES)
        }.getOrElse {
            runCatching { pm.getInstalledPackages(PackageManager.GET_PERMISSIONS) }.getOrDefault(emptyList())
        }
        val out = ArrayList<AppInfo>(pkgs.size)
        for (pi in pkgs) {
            runCatching { toAppInfo(pm, pi) }.getOrNull()?.let { out.add(it) }
        }
        return out.sortedWith(compareBy({ it.system }, { it.name.lowercase() }))
    }

    private fun toAppInfo(pm: PackageManager, pi: PackageInfo): AppInfo? {
        val ai: ApplicationInfo = pi.applicationInfo ?: return null
        val src = ai.sourceDir ?: return null
        val name = runCatching { pm.getApplicationLabel(ai).toString() }.getOrDefault(pi.packageName)
        val system = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0

        @Suppress("DEPRECATION")
        val installerPkg = runCatching { pm.getInstallerPackageName(pi.packageName) }.getOrNull()
        val installer = when {
            installerPkg == "com.android.vending" -> "Play Store"
            system && installerPkg == null -> "System"
            installerPkg == null -> "Unknown source"
            else -> installerPkg
        }

        val reqPerms = pi.requestedPermissions?.toList() ?: emptyList()
        val perms = mapPermissions(reqPerms, pi.services)
        val services = mapServices(pi.services)

        val min = if (Build.VERSION.SDK_INT >= 24) ai.minSdkVersion else 0

        return AppInfo(
            id = pi.packageName,
            name = name,
            pkg = pi.packageName,
            ver = pi.versionName ?: "?",
            installed = dateFmt.format(Date(pi.firstInstallTime)),
            updated = dateFmt.format(Date(pi.lastUpdateTime)),
            installer = installer,
            system = system,
            target = ai.targetSdkVersion,
            min = min,
            size = formatSize(File(src).length()),
            iconBg = palette[colorIndex(pi.packageName)],
            perms = perms,
            services = services,
            vendors = emptyList(),
            vt = Vt(0, 0),
            sourceDir = src
        )
    }

    private fun mapPermissions(req: List<String>, services: Array<android.content.pm.ServiceInfo>?): List<String> {
        fun any(vararg p: String) = p.any { req.contains(it) }
        val out = LinkedHashSet<String>()
        if (any("android.permission.CAMERA")) out.add("Camera")
        if (any("android.permission.RECORD_AUDIO")) out.add("Microphone")
        if (any("android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION")) out.add("Location")
        if (any("android.permission.READ_SMS", "android.permission.SEND_SMS", "android.permission.RECEIVE_SMS")) out.add("SMS")
        if (any("android.permission.READ_CONTACTS", "android.permission.WRITE_CONTACTS")) out.add("Contacts")
        if (any(
                "android.permission.READ_EXTERNAL_STORAGE", "android.permission.WRITE_EXTERNAL_STORAGE",
                "android.permission.READ_MEDIA_IMAGES", "android.permission.READ_MEDIA_VIDEO", "android.permission.READ_MEDIA_AUDIO"
            )
        ) out.add("Storage")
        if (any("android.permission.READ_PHONE_STATE", "android.permission.CALL_PHONE")) out.add("Phone")
        if (any("android.permission.BLUETOOTH", "android.permission.BLUETOOTH_CONNECT", "android.permission.BLUETOOTH_SCAN")) out.add("Bluetooth")
        if (any("android.permission.SYSTEM_ALERT_WINDOW")) out.add("Overlay")
        if (any("android.permission.REQUEST_INSTALL_PACKAGES")) out.add("Package Install")
        if (declaresServiceWith(services, "android.permission.BIND_ACCESSIBILITY_SERVICE")) out.add("Accessibility")
        if (declaresServiceWith(services, "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE")) out.add("Notification Listener")
        return out.toList()
    }

    private fun declaresServiceWith(services: Array<android.content.pm.ServiceInfo>?, permission: String): Boolean =
        services?.any { it.permission == permission } == true

    private fun mapServices(pkgServices: Array<android.content.pm.ServiceInfo>?): List<ServiceInfo> {
        if (pkgServices == null || Build.VERSION.SDK_INT < 29) return emptyList()
        val out = ArrayList<ServiceInfo>()
        for (s in pkgServices) {
            val mask = s.foregroundServiceType
            if (mask == 0) continue
            val exported = s.exported
            val flag = exported && (mask and (64 or 128)) != 0 // exported camera/microphone FGS
            out.add(
                ServiceInfo(
                    name = s.name.substringAfterLast('.'),
                    type = fgTypeLabel(mask),
                    exported = exported,
                    perms = listOfNotNull(s.permission?.substringAfterLast('.')),
                    flag = flag
                )
            )
        }
        return out
    }

    private fun fgTypeLabel(mask: Int): String {
        val parts = mutableListOf<String>()
        if (mask and 1 != 0) parts.add("dataSync")
        if (mask and 2 != 0) parts.add("mediaPlayback")
        if (mask and 4 != 0) parts.add("phoneCall")
        if (mask and 8 != 0) parts.add("location")
        if (mask and 16 != 0) parts.add("connectedDevice")
        if (mask and 64 != 0) parts.add("camera")
        if (mask and 128 != 0) parts.add("microphone")
        if (mask and 1073741824 != 0) parts.add("specialUse")
        if (parts.isEmpty()) parts.add("foreground")
        return parts.joinToString(" + ")
    }

    private fun colorIndex(pkg: String): Int {
        val n = palette.size
        return ((pkg.hashCode() % n) + n) % n
    }

    private fun formatSize(bytes: Long): String = when {
        bytes >= 1024L * 1024L -> "${bytes / (1024L * 1024L)} MB"
        bytes > 0 -> "${bytes / 1024L} KB"
        else -> "—"
    }
}
