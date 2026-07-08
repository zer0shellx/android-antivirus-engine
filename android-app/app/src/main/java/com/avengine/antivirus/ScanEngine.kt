package com.avengine.antivirus

import android.content.Context
import android.net.Uri
import androidx.documentfile.provider.DocumentFile
import com.avengine.antivirus.model.ScanMatch
import com.avengine.antivirus.model.Signature
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.security.MessageDigest

/**
 * Hashes every file directly under a user-picked folder (via Storage Access Framework) and
 * checks it against the known-signature list. Single-level only, and pure-Kotlin hashing --
 * no NDK/native code needed for a hash-matching prototype.
 */
class ScanEngine(private val context: Context) {

    suspend fun scan(treeUri: Uri, signatures: List<Signature>): List<ScanMatch> =
        withContext(Dispatchers.IO) {
            val bySha256 = signatures.associateBy { it.sha256 }
            val root = DocumentFile.fromTreeUri(context, treeUri) ?: return@withContext emptyList()

            root.listFiles()
                .filter { it.isFile }
                .mapNotNull { doc ->
                    val hash = hashOf(doc.uri) ?: return@mapNotNull null
                    val signature = bySha256[hash] ?: return@mapNotNull null
                    ScanMatch(fileName = doc.name ?: "unknown", documentUri = doc.uri, signature = signature)
                }
        }

    private fun hashOf(uri: Uri): String? {
        val digest = MessageDigest.getInstance("SHA-256")
        val stream = context.contentResolver.openInputStream(uri) ?: return null
        stream.use { input ->
            val buffer = ByteArray(8192)
            while (true) {
                val read = input.read(buffer)
                if (read == -1) break
                digest.update(buffer, 0, read)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }
}
