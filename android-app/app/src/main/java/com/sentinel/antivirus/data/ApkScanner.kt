package com.sentinel.antivirus.data

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import java.io.File

/** Manifest metadata parsed out of a scanned APK, when it is a valid APK. */
data class ApkMeta(
    val pkg: String,
    val versionName: String,
    val targetSdk: Int,
    val minSdk: Int
)

/** The outcome of scanning one user-picked file. */
data class ApkScanResult(
    val fileName: String,
    val sizeLabel: String,
    val md5: String,
    val sha256: String,
    val match: SigMatch?,
    val meta: ApkMeta?,
    /** Source content URI, retained so a matched file can be quarantined. */
    val uri: Uri
)

/** Holds the most recent APK scan so the screen can render it after navigation. */
object ApkScanState {
    var result: ApkScanResult? = null
}

object ApkScanner {

    /**
     * Hash a user-picked file and match it against [SignatureDb]. Runs
     * blocking I/O — call from a background thread. Any file type is
     * accepted (an EICAR test file works); APK manifest metadata is added
     * when the file parses as an APK.
     */
    fun scan(ctx: Context, uri: Uri): ApkScanResult {
        val resolver = ctx.contentResolver

        var name = "unknown-file"
        var size = -1L
        resolver.query(uri, null, null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (nameIdx >= 0) name = cursor.getString(nameIdx) ?: name
                if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) size = cursor.getLong(sizeIdx)
            }
        }

        // Copy to a private temp file: hashing and APK parsing both need to
        // read it, and getPackageArchiveInfo requires a real file path.
        val tmp = File.createTempFile("scan", ".apk", ctx.cacheDir)
        try {
            resolver.openInputStream(uri)?.use { ins ->
                tmp.outputStream().use { outs -> ins.copyTo(outs, 64 * 1024) }
            } ?: throw IllegalStateException("cannot open picked file")
            if (size < 0) size = tmp.length()

            val hashes = Hashing.hash(tmp)

            val meta = ctx.packageManager.getPackageArchiveInfo(tmp.absolutePath, 0)?.let { pi ->
                ApkMeta(
                    pkg = pi.packageName,
                    versionName = pi.versionName ?: "?",
                    targetSdk = pi.applicationInfo?.targetSdkVersion ?: 0,
                    minSdk = pi.applicationInfo?.minSdkVersion ?: 0
                )
            }

            return ApkScanResult(
                fileName = name,
                sizeLabel = sizeLabel(size),
                md5 = hashes.md5,
                sha256 = hashes.sha256,
                match = SignatureDb.match(hashes.md5, hashes.sha256),
                meta = meta,
                uri = uri
            )
        } finally {
            tmp.delete()
        }
    }

    fun sizeLabel(bytes: Long): String = when {
        bytes >= 1024 * 1024 -> "%.1f MB".format(bytes / (1024.0 * 1024.0))
        bytes >= 1024 -> "%.0f KB".format(bytes / 1024.0)
        bytes >= 0 -> "$bytes B"
        else -> "?"
    }
}
