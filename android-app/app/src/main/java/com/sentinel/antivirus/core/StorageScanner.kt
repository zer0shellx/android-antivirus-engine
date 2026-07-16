package com.sentinel.antivirus.core

import android.content.Context
import android.os.Environment
import java.io.File

/**
 * Best-effort scan of accessible storage for APK/DEX/archive files. Under
 * scoped storage (Android 11+) without all-files access this is limited to
 * app-owned directories, so an empty result is normal and honest.
 */
object StorageScanner {

    data class Found(
        val name: String,
        val path: String,
        val size: String,
        val type: String,
        val suspicious: Boolean
    )

    private val EXT = setOf("apk", "dex", "jar", "zip", "apks", "xapk")

    fun scan(ctx: Context): List<Found> {
        val roots = mutableListOf<File>()
        runCatching { ctx.getExternalFilesDirs(null).filterNotNull().forEach { roots.add(it) } }
        @Suppress("DEPRECATION")
        runCatching { Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)?.let { roots.add(it) } }
        @Suppress("DEPRECATION")
        runCatching { roots.add(File(Environment.getExternalStorageDirectory(), "Download")) }

        val out = LinkedHashMap<String, Found>()
        for (root in roots) {
            runCatching {
                if (!root.exists()) return@runCatching
                root.walkTopDown().maxDepth(4).forEach { f ->
                    if (out.size >= 60) return@forEach
                    if (f.isFile) {
                        val ext = f.extension.lowercase()
                        if (ext in EXT) {
                            val hidden = f.name.startsWith(".") || (f.parent?.contains("/.") == true)
                            val suspicious = ext == "apk" || ext == "dex" || hidden
                            out[f.absolutePath] = Found(
                                name = f.name,
                                path = f.parent ?: "",
                                size = formatSize(f.length()),
                                type = ext.uppercase(),
                                suspicious = suspicious
                            )
                        }
                    }
                }
            }
        }
        return out.values.sortedByDescending { it.suspicious }
    }

    private fun formatSize(bytes: Long): String = when {
        bytes >= 1024L * 1024L -> "${bytes / (1024L * 1024L)} MB"
        bytes > 0 -> "${bytes / 1024L} KB"
        else -> "0 KB"
    }
}
