package com.avengine.antivirus.platform

import android.content.Context
import android.net.Uri
import androidx.documentfile.provider.DocumentFile
import com.avengine.antivirus.domain.model.ScannedFile
import com.avengine.antivirus.domain.ports.FileScanner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.security.MessageDigest

class AndroidFileScanner(private val context: Context) : FileScanner<Uri> {

    override suspend fun scan(target: Uri): List<ScannedFile<Uri>> =
        withContext(Dispatchers.IO) {
            val root = DocumentFile.fromTreeUri(context, target) ?: return@withContext emptyList()
            scanDirectory(root, prefix = "", depth = 0)
        }

    private fun scanDirectory(
        directory: DocumentFile,
        prefix: String,
        depth: Int,
    ): List<ScannedFile<Uri>> {
        if (depth > MAX_SCAN_DEPTH) return emptyList()

        return directory.listFiles().flatMap { doc ->
            val name = doc.name ?: "unknown"
            val displayName = if (prefix.isBlank()) name else "$prefix/$name"

            when {
                doc.isDirectory -> scanDirectory(doc, displayName, depth + 1)
                doc.isFile -> hashOf(doc.uri)?.let { hashes ->
                    listOf(
                        ScannedFile(
                            handle = doc.uri,
                            fileName = displayName,
                            md5 = hashes.md5,
                            sha256 = hashes.sha256,
                        )
                    )
                } ?: emptyList()
                else -> emptyList()
            }
        }
    }

    private fun hashOf(uri: Uri): FileHashes? {
        val md5 = MessageDigest.getInstance("MD5")
        val sha256 = MessageDigest.getInstance("SHA-256")
        val stream = context.contentResolver.openInputStream(uri) ?: return null
        stream.use { input ->
            val buffer = ByteArray(8192)
            while (true) {
                val read = input.read(buffer)
                if (read == -1) break
                md5.update(buffer, 0, read)
                sha256.update(buffer, 0, read)
            }
        }
        return FileHashes(md5 = md5.hexDigest(), sha256 = sha256.hexDigest())
    }

    private fun MessageDigest.hexDigest(): String =
        digest().joinToString("") { "%02x".format(it) }

    private data class FileHashes(
        val md5: String,
        val sha256: String,
    )

    companion object {
        private const val MAX_SCAN_DEPTH = 20
    }
}
