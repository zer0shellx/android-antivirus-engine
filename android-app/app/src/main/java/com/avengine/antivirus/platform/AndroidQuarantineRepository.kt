package com.avengine.antivirus.platform

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.core.app.ActivityCompat
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.documentfile.provider.DocumentFile
import com.avengine.antivirus.domain.model.QuarantineResult
import com.avengine.antivirus.domain.model.ScanMatch
import com.avengine.antivirus.domain.ports.QuarantineRepository
import java.io.File
import java.io.InputStream
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.CipherOutputStream
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

class AndroidQuarantineRepository(private val context: Context) : QuarantineRepository<Uri> {

    private val quarantineDir: File by lazy {
        File(context.filesDir, "quarantine").apply { mkdirs() }
    }

    override fun quarantine(match: ScanMatch<Uri>): QuarantineResult {
        val safeName = safeFileName(match.file.fileName)
        val destination = File(quarantineDir, "${System.currentTimeMillis()}_$safeName.qtn")

        val copied = context.contentResolver.openInputStream(match.file.handle)?.use { input ->
            encryptToQuarantine(input, destination)
            true
        } ?: false

        if (!copied) {
            return QuarantineResult(
                copied = false,
                originalDeleted = false,
                reason = "copy failed",
            )
        }

        val deleted = DocumentFile.fromSingleUri(context, match.file.handle)?.delete() ?: false
        if (deleted) notify(match)

        return QuarantineResult(
            copied = true,
            originalDeleted = deleted,
            location = destination.name,
            reason = if (deleted) null else "encrypted but original delete failed",
        )
    }

    private fun encryptToQuarantine(input: InputStream, destination: File) {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())

        destination.outputStream().use { fileOut ->
            fileOut.write(cipher.iv.size)
            fileOut.write(cipher.iv)
            CipherOutputStream(fileOut, cipher).use { encryptedOut ->
                input.copyTo(encryptedOut)
            }
        }
    }

    private fun getOrCreateKey(): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = keyStore.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry
        if (existing != null) return existing.secretKey

        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .build()

        keyGenerator.init(spec)
        return keyGenerator.generateKey()
    }

    private fun notify(match: ScanMatch<Uri>) {
        ensureChannel()

        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("Threat quarantined")
            .setContentText("${match.signature.name} found in ${match.file.fileName}")
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            ActivityCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED
        ) {
            NotificationManagerCompat.from(context)
                .notify(match.file.fileName.hashCode(), notification)
        }
    }

    private fun ensureChannel() {
        val channel = NotificationChannel(
            CHANNEL_ID, "Threat Detections", NotificationManager.IMPORTANCE_HIGH
        )
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(channel)
    }

    private fun safeFileName(name: String): String {
        val safe = name.replace(Regex("[^A-Za-z0-9._-]"), "_").take(MAX_FILE_NAME_LENGTH)
        return safe.ifBlank { "quarantined_file" }
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val CHANNEL_ID = "avengine_threats"
        private const val KEY_ALIAS = "avengine_quarantine_key"
        private const val MAX_FILE_NAME_LENGTH = 120
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
    }
}
