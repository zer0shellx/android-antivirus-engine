package com.avengine.antivirus.platform

import android.content.Context
import android.content.pm.ActivityInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.ProviderInfo
import android.content.pm.ServiceInfo
import android.net.Uri
import android.os.Build
import com.avengine.antivirus.domain.model.ApkMetadata
import com.avengine.antivirus.domain.model.ExportedComponent
import com.avengine.antivirus.domain.model.ScannedFile
import com.avengine.antivirus.domain.ports.ApkAnalyzer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

class AndroidApkAnalyzer(private val context: Context) : ApkAnalyzer<Uri> {

    override suspend fun analyze(file: ScannedFile<Uri>): ApkMetadata? =
        withContext(Dispatchers.IO) {
            val tempFile = File(context.cacheDir, "apk-analysis-${safeHash(file.sha256)}.apk")
            try {
                copyToTemp(file, tempFile) ?: return@withContext null
                val packageInfo = parsePackage(tempFile) ?: return@withContext null
                packageInfo.toMetadata()
            } catch (_: Exception) {
                null
            } finally {
                runCatching { tempFile.delete() }
            }
        }

    private fun copyToTemp(file: ScannedFile<Uri>, tempFile: File): File? {
        val input = context.contentResolver.openInputStream(file.handle) ?: return null
        input.use { source ->
            tempFile.outputStream().use { target -> source.copyTo(target) }
        }
        return if (tempFile.length() > 0L) tempFile else null
    }

    private fun parsePackage(tempFile: File): PackageInfo? {
        val flags = PackageManager.GET_PERMISSIONS or
            PackageManager.GET_ACTIVITIES or
            PackageManager.GET_SERVICES or
            PackageManager.GET_RECEIVERS or
            PackageManager.GET_PROVIDERS

        @Suppress("DEPRECATION")
        return context.packageManager.getPackageArchiveInfo(tempFile.absolutePath, flags)
    }

    private fun PackageInfo.toMetadata(): ApkMetadata =
        ApkMetadata(
            packageName = packageName ?: "unknown",
            versionName = versionName,
            versionCode = safeVersionCode(),
            targetSdkVersion = applicationInfo?.targetSdkVersion ?: 0,
            permissions = requestedPermissions?.toList().orEmpty(),
            exportedComponents = exportedActivities() +
                exportedServices() +
                exportedReceivers() +
                exportedProviders(),
        )

    @Suppress("DEPRECATION")
    private fun PackageInfo.safeVersionCode(): Long =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            longVersionCode
        } else {
            versionCode.toLong()
        }

    private fun PackageInfo.exportedActivities(): List<ExportedComponent> =
        activities.orEmpty()
            .filter { it.exported }
            .map { it.toExportedComponent("activity") }

    private fun PackageInfo.exportedServices(): List<ExportedComponent> =
        services.orEmpty()
            .filter { it.exported }
            .map { it.toExportedComponent("service") }

    private fun PackageInfo.exportedReceivers(): List<ExportedComponent> =
        receivers.orEmpty()
            .filter { it.exported }
            .map { it.toExportedComponent("receiver") }

    private fun PackageInfo.exportedProviders(): List<ExportedComponent> =
        providers.orEmpty()
            .filter { it.exported }
            .map { it.toExportedComponent("provider") }

    private fun ActivityInfo.toExportedComponent(type: String): ExportedComponent =
        ExportedComponent(name = name, type = type)

    private fun ServiceInfo.toExportedComponent(type: String): ExportedComponent =
        ExportedComponent(name = name, type = type)

    private fun ProviderInfo.toExportedComponent(type: String): ExportedComponent =
        ExportedComponent(name = name, type = type)

    private fun safeHash(value: String): String =
        value.filter { it.isLetterOrDigit() }.ifBlank { "unknown" }.take(64)
}
