package com.sentinel.antivirus.data

import java.io.File
import java.io.InputStream
import java.security.MessageDigest

/** MD5 + SHA-256 of one file, computed in a single read pass. */
data class FileHashes(val md5: String, val sha256: String)

object Hashing {

    fun hash(stream: InputStream): FileHashes {
        val md5 = MessageDigest.getInstance("MD5")
        val sha = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(64 * 1024)
        stream.use { ins ->
            while (true) {
                val read = ins.read(buf)
                if (read <= 0) break
                md5.update(buf, 0, read)
                sha.update(buf, 0, read)
            }
        }
        return FileHashes(hex(md5.digest()), hex(sha.digest()))
    }

    fun hash(file: File): FileHashes = hash(file.inputStream())

    private fun hex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }
}
