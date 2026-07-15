package com.sentinel.antivirus.data

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.CipherOutputStream
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/** One entry in the encrypted quarantine vault. */
data class QuarantineRecord(
    val id: String,
    val originalName: String,
    val signatureName: String,
    val category: String,
    val severity: String,
    val sha256: String,
    val quarantinedAt: Long,
    val vaultFile: String,
    val sizeBytes: Long,
    /**
     * Whether the source file was actually removed after being vaulted. False
     * means an encrypted copy exists but the threat is still in place — the UI
     * must not claim the file was "moved" in that case.
     */
    val originalRemoved: Boolean = false
)

/**
 * Encrypted quarantine vault. A detected file is copied into a ".qtn" file
 * under filesDir/quarantine, encrypted with AES-GCM under a key held in the
 * Android Keystore (never exported), and a record is persisted. The vaulted
 * copy is recoverable for analysis.
 *
 * Removing the original is best-effort and often impossible: a file picked via
 * GetContent is handed over read-only, so it can only be vaulted, not deleted.
 * Files reached through a granted SAF tree can be deleted. Each record carries
 * [QuarantineRecord.originalRemoved] so callers can report what actually
 * happened instead of assuming the threat is gone.
 */
object Quarantine {

    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "sentinel_quarantine_key"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val RECORDS_FILE = "quarantine_records.json"

    private lateinit var appCtx: Context
    private val records = mutableListOf<QuarantineRecord>()
    private var loaded = false

    fun init(ctx: Context) {
        appCtx = ctx.applicationContext
        if (!loaded) {
            loadRecords()
            loaded = true
        }
    }

    fun all(): List<QuarantineRecord> = records.sortedByDescending { it.quarantinedAt }

    fun count(): Int = records.size

    private fun vaultDir(): File = File(appCtx.filesDir, "quarantine").apply { mkdirs() }

    /**
     * Encrypt a copy of [uri] into the vault, then try to remove the source.
     * Runs blocking I/O — call off the UI thread. Returns the record, or null
     * on failure. Check [QuarantineRecord.originalRemoved] before telling the
     * user the threat is gone.
     */
    fun quarantine(uri: Uri, result: ApkScanResult, match: SigMatch, timeMillis: Long): QuarantineRecord? {
        return try {
            val id = "${timeMillis}_${result.sha256.take(8)}"
            val vaultFile = File(vaultDir(), "$id.qtn")
            appCtx.contentResolver.openInputStream(uri)?.use { input ->
                encrypt(input, vaultFile)
            } ?: return null

            val record = QuarantineRecord(
                id = id,
                originalName = result.fileName,
                signatureName = match.name,
                category = match.category,
                severity = match.severity,
                sha256 = result.sha256,
                quarantinedAt = timeMillis,
                vaultFile = vaultFile.name,
                sizeBytes = vaultFile.length(),
                // Only attempt this once the copy is safely encrypted.
                originalRemoved = tryDeleteOriginal(uri)
            )
            records.add(record)
            saveRecords()
            record
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Best-effort removal of the vaulted source. Succeeds for documents in a
     * granted SAF tree; fails (harmlessly) for read-only GetContent URIs, which
     * the platform gives no delete permission for.
     */
    private fun tryDeleteOriginal(uri: Uri): Boolean = runCatching {
        DocumentsContract.deleteDocument(appCtx.contentResolver, uri)
    }.getOrDefault(false)

    /** Permanently delete a quarantined item's encrypted blob and record. */
    fun delete(id: String): Boolean {
        val record = records.find { it.id == id } ?: return false
        runCatching { File(vaultDir(), record.vaultFile).delete() }
        records.remove(record)
        saveRecords()
        return true
    }

    private fun encrypt(input: java.io.InputStream, destination: File) {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        destination.outputStream().use { fileOut ->
            // Prefix the GCM IV so the blob is self-describing for later decryption.
            fileOut.write(cipher.iv.size)
            fileOut.write(cipher.iv)
            CipherOutputStream(fileOut, cipher).use { input.copyTo(it) }
        }
    }

    private fun getOrCreateKey(): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (keyStore.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build()
        )
        return generator.generateKey()
    }

    private fun loadRecords() {
        records.clear()
        val file = File(appCtx.filesDir, RECORDS_FILE)
        if (!file.exists()) return
        runCatching {
            val arr = JSONArray(file.readText())
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                records.add(
                    QuarantineRecord(
                        id = o.getString("id"),
                        originalName = o.getString("originalName"),
                        signatureName = o.getString("signatureName"),
                        category = o.getString("category"),
                        severity = o.getString("severity"),
                        sha256 = o.getString("sha256"),
                        quarantinedAt = o.getLong("quarantinedAt"),
                        vaultFile = o.getString("vaultFile"),
                        sizeBytes = o.getLong("sizeBytes"),
                        // Absent in records written before this field existed.
                        originalRemoved = o.optBoolean("originalRemoved", false)
                    )
                )
            }
        }
    }

    private fun saveRecords() {
        val arr = JSONArray()
        records.forEach { r ->
            arr.put(
                JSONObject()
                    .put("id", r.id)
                    .put("originalName", r.originalName)
                    .put("signatureName", r.signatureName)
                    .put("category", r.category)
                    .put("severity", r.severity)
                    .put("sha256", r.sha256)
                    .put("quarantinedAt", r.quarantinedAt)
                    .put("vaultFile", r.vaultFile)
                    .put("sizeBytes", r.sizeBytes)
                    .put("originalRemoved", r.originalRemoved)
            )
        }
        runCatching { File(appCtx.filesDir, RECORDS_FILE).writeText(arr.toString()) }
    }
}
