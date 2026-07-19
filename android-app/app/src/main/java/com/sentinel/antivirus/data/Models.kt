package com.sentinel.antivirus.data

import com.sentinel.antivirus.data.deep.ScanDepth
import com.sentinel.antivirus.data.deep.ScanVerdict

/** A declared (foreground) service inside an installed application. */
data class ServiceInfo(
    val name: String,
    val type: String,
    val exported: Boolean,
    val perms: List<String>,
    val flag: Boolean = false
)

/**
 * One entry in the local signature database. Mirrors the schema served by the
 * backend at `GET /signatures` and bundled in `signatures.json`
 * (md5, sha256, name, category, severity).
 */
data class Signature(
    val md5: String,
    val sha256: String,
    val name: String,
    val category: String,
    val severity: String
)

/**
 * The result of matching an app's file hash against the signature database.
 * A non-null value on [AppInfo] means the scan found a hash match; null means
 * the app is clean against the local definitions.
 */
data class SigMatch(
    val name: String,
    val category: String,
    val severity: String,
    val matchedHashType: String
)

/**
 * What the scanner actually established about an app.
 *
 * Exists because a null [AppInfo.sig] used to mean two different things —
 * "hashed, and clean" and "never hashed at all" — and the UI reported both as
 * "No match". An app whose APK could not be read is not clean; it is unknown,
 * and saying otherwise is the one thing an antivirus must never do.
 */
enum class ScanState {
    /** No scan has run yet. Says nothing about the app. */
    NOT_SCANNED,

    /** Hashed, and no signature matched. */
    CLEAN,

    /** Hashed, and a signature matched. */
    MATCHED,

    /** A scan was attempted and failed — unreadable APK, I/O error, no path. */
    FAILED
}

/** A single installed application and everything the analyzers know about it. */
data class AppInfo(
    val id: String,
    val name: String,
    val pkg: String,
    val ver: String,
    val installed: String,
    val updated: String,
    val installer: String,
    val system: Boolean,
    val target: Int,
    val min: Int,
    val size: String,
    val iconBg: Long,
    val perms: List<String>,
    val services: List<ServiceInfo>,
    /** Non-null once a scan matched this app's APK hash against the signature DB. */
    var sig: SigMatch?,
    /** Path to the installed base APK on disk; null for sample data. */
    val srcDir: String? = null,
    /**
     * Paths to the app's split APKs, empty for a single-APK install.
     *
     * Each split is a complete APK that may carry its own code and native
     * libraries, so these are scanned alongside the base rather than assumed to
     * be resources.
     */
    val splitDirs: List<String> = emptyList()
) {
    /** Risk score is computed lazily by [RiskEngine]; carried here for sorted lists. */
    var score: Int = 0

    /** Real SHA-256 of the APK, computed by the full-device scan. */
    var sha256: String? = null

    /** Real MD5 retained for telemetry when this scan produces a finding. */
    var md5: String? = null

    /** Unified signature + heuristic answer from the most recent scan. */
    var analysisVerdict: ScanVerdict? = null

    /** Whether the answer came from a fast, deep, or cached analysis. */
    var scanDepth: ScanDepth? = null

    /**
     * What the last scan established. Never infer this from [sig] being null —
     * that cannot tell "clean" apart from "not scanned" or "scan failed".
     */
    var scanState: ScanState = ScanState.NOT_SCANNED

    val letter: String get() = name.take(1)
}

/** A weighted behavior indicator that contributes points to the risk score. */
data class Weight(
    val label: String,
    val pts: Int,
    val test: (AppInfo) -> Boolean
)
