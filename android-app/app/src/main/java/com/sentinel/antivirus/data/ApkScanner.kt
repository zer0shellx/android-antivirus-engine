package com.sentinel.antivirus.data

import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.OpenableColumns
import com.sentinel.antivirus.data.deep.ApkInspector
import com.sentinel.antivirus.data.deep.RuleDb
import com.sentinel.antivirus.data.deep.RuleEngine
import com.sentinel.antivirus.data.deep.RuleHit
import com.sentinel.antivirus.data.deep.ScanEvidence
import com.sentinel.antivirus.data.deep.ScanOrchestrator
import com.sentinel.antivirus.data.deep.ScanVerdict
import com.sentinel.antivirus.data.deep.VerdictEngine
import com.sentinel.antivirus.data.deep.ZeroDayClassifier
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
    val uri: Uri,
    /**
     * The fused verdict. Null only when the file is not an APK — there is no
     * code to analyse in a text file, and the hash result stands alone.
     */
    val verdict: ScanVerdict? = null,
    /** Rules that fired, for the reasons list. */
    val hits: List<RuleHit> = emptyList(),
    /** Native libraries found. Code this scanner cannot read. */
    val nativeLibs: List<String> = emptyList(),
    /** Highest per-entry entropy; near 8 suggests a packed payload. */
    val maxEntropy: Double = 0.0,
    /** False when the APK could not be opened or held no readable DEX. */
    val deepScanned: Boolean = false
)

/** Holds the most recent APK scan so the screen can render it after navigation. */
object ApkScanState {
    var result: ApkScanResult? = null
}

object ApkScanner {

    /**
     * Hash a user-picked file, match it against [SignatureDb], and — when it is
     * an APK — open it up and run the heuristic rules over its code.
     *
     * This is the one scan that always goes deep. Everywhere else the
     * orchestrator weighs the cost, but here the user has picked a single file
     * and is waiting on the answer: they are asking "should I install this?",
     * which is exactly the question a hash cannot answer for a sample nobody has
     * catalogued yet.
     *
     * Runs blocking I/O — call from a background thread. Any file type is
     * accepted (an EICAR test file works).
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
            val signature = SignatureDb.match(hashes.md5, hashes.sha256)

            val archive = ctx.packageManager.getPackageArchiveInfo(
                tmp.absolutePath,
                PackageManager.GET_PERMISSIONS
            )
            val meta = archive?.let { pi ->
                ApkMeta(
                    pkg = pi.packageName,
                    versionName = pi.versionName ?: "?",
                    targetSdk = pi.applicationInfo?.targetSdkVersion ?: 0,
                    minSdk = pi.applicationInfo?.minSdkVersion ?: 0
                )
            }

            // Not an APK (an EICAR text file, say). There is no code to analyse,
            // so the hash result stands on its own.
            if (archive == null) {
                return ApkScanResult(
                    fileName = name, sizeLabel = sizeLabel(size),
                    md5 = hashes.md5, sha256 = hashes.sha256,
                    match = signature, meta = null, uri = uri,
                    verdict = VerdictEngine.decide(signature, emptyList(), scanCompleted = true, deepCompleted = false)
                )
            }

            RuleDb.load(ctx)
            val deep = ApkInspector.inspect(tmp)
            val evidence = ScanEvidence(
                permissions = AppCatalog.friendlyPermissions(archive.requestedPermissions).toSet(),
                strings = deep.strings,
                nativeLibCount = deep.nativeLibs.size,
                maxEntropy = deep.maxEntropy,
                // A picked file has no installer, and its components are not
                // registered on the device — so neither condition can be judged
                // here, and leaving them false keeps us from inventing evidence.
                installerUnknown = false,
                hasUnprotectedExported = false,
                // Everything the inspector recovered from the file itself. These
                // were previously dropped here, which left every certificate,
                // indicator, component, native and evasion rule unable to fire on
                // a file the user picked — the one scan they asked for directly.
                apiCalls = deep.apiCalls,
                certificate = deep.certificate,
                ioc = deep.ioc,
                components = deep.components,
                native = deep.native,
                evasion = deep.evasion,
                taint = deep.taint,
                // A resource-only split has no code by design. Treating that as
                // an incomplete analysis would report an ordinary file as one we
                // failed to read.
                deepComplete = deep.complete || deep.codeless
            )
            val hits = RuleEngine.evaluate(evidence, RuleDb.rules)

            // A picked file is a targeted, one-off scan the user asked for
            // directly — exactly the case that earns the same ML second opinion
            // and cloud reputation lookup an installed-app deep scan gets. The
            // reputation call returns NONE when no backend is configured, so this
            // only ever adds detection, never blocks a scan.
            val ml = ZeroDayClassifier.classify(evidence, tflite = ScanOrchestrator.mlModel(ctx))
            val reputation = Backend.fetchReputation(hashes.sha256)

            return ApkScanResult(
                fileName = name,
                sizeLabel = sizeLabel(size),
                md5 = hashes.md5,
                sha256 = hashes.sha256,
                match = signature,
                meta = meta,
                uri = uri,
                verdict = VerdictEngine.decide(
                    signature, hits, scanCompleted = true,
                    deepCompleted = deep.complete || deep.codeless,
                    reputation = reputation, ml = ml
                ),
                hits = hits,
                nativeLibs = deep.nativeLibs,
                maxEntropy = deep.maxEntropy,
                deepScanned = deep.complete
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
