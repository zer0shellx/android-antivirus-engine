package com.sentinel.antivirus.core

import java.io.File
import java.io.InputStream
import java.security.MessageDigest

/** Computes file signatures (hashes) used to query threat intelligence. */
object HashUtil {

    /** Streaming SHA-256 of a file, or null if it can't be read. */
    fun sha256OfFile(path: String): String? =
        try { File(path).inputStream().use { sha256OfStream(it) } } catch (e: Exception) { null }

    /** Streaming SHA-256 of an arbitrary input stream (e.g. a picked APK Uri). */
    fun sha256OfStream(input: InputStream): String? = try {
        val md = MessageDigest.getInstance("SHA-256")
        input.use { ins ->
            val buf = ByteArray(1 shl 16)
            while (true) {
                val n = ins.read(buf)
                if (n < 0) break
                md.update(buf, 0, n)
            }
        }
        md.digest().joinToString("") { "%02x".format(it) }
    } catch (e: Exception) {
        null
    }
}
