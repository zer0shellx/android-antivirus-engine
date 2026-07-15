package com.sentinel.antivirus.data

import android.content.Context
import android.net.Uri
import androidx.documentfile.provider.DocumentFile

/** One scannable file found while walking a user-picked folder tree. */
data class ScannedFile(
    val name: String,
    val path: String,
    val ext: String,
    val sizeBytes: Long,
    val sha256: String?,
    val match: SigMatch?
)

data class StorageScanResult(
    val inspected: Int,
    val suspicious: Int,
    val folderName: String,
    val files: List<ScannedFile>
)

/** Holds the latest storage scan so the screen survives navigation. */
object StorageScanState {
    var result: StorageScanResult? = null
}

/**
 * Walks a user-granted folder tree (via Storage Access Framework) and hashes
 * every APK/DEX/archive it finds, matching each against [SignatureDb]. Scoped
 * storage means the user grants one tree at a time — the honest limit for a
 * non-system app, documented in the threat model.
 */
object StorageScanner {

    private val TARGET_EXT = setOf("apk", "apks", "xapk", "dex", "jar", "zip")
    private const val MAX_FILES = 500

    fun scan(ctx: Context, treeUri: Uri, onProgress: (inspected: Int, name: String) -> Unit): StorageScanResult {
        val root = DocumentFile.fromTreeUri(ctx, treeUri)
        val folderName = root?.name ?: "Selected folder"
        val out = mutableListOf<ScannedFile>()
        if (root == null || !root.isDirectory) {
            return StorageScanResult(0, 0, folderName, out)
        }

        var inspected = 0
        val stack = ArrayDeque<Pair<DocumentFile, String>>()
        stack.addLast(root to (root.name ?: ""))

        while (stack.isNotEmpty() && inspected < MAX_FILES) {
            val (dir, prefix) = stack.removeLast()
            for (child in dir.listFiles()) {
                if (inspected >= MAX_FILES) break
                val childName = child.name ?: continue
                if (child.isDirectory) {
                    stack.addLast(child to "$prefix/$childName")
                    continue
                }
                val ext = childName.substringAfterLast('.', "").lowercase()
                if (ext !in TARGET_EXT) continue

                inspected++
                onProgress(inspected, childName)
                var sha: String? = null
                val match = try {
                    ctx.contentResolver.openInputStream(child.uri)?.use { input ->
                        val h = Hashing.hash(input)
                        sha = h.sha256
                        SignatureDb.match(h.md5, h.sha256)
                    }
                } catch (_: Exception) {
                    null
                }
                out.add(ScannedFile(childName, prefix, ext, child.length(), sha, match))
            }
        }

        // Threats first, then by size.
        val sorted = out.sortedWith(compareByDescending<ScannedFile> { it.match != null }.thenByDescending { it.sizeBytes })
        return StorageScanResult(inspected, out.count { it.match != null }, folderName, sorted)
    }
}
