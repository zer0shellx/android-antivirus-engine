package com.avengine.antivirus.domain.model

data class ScannedFile<T>(
    val handle: T,
    val fileName: String,
    val md5: String,
    val sha256: String,
)

data class ScanMatch<T>(
    val file: ScannedFile<T>,
    val signature: Signature,
    val matchedHashType: String,
)

data class QuarantineResult(
    val copied: Boolean,
    val originalDeleted: Boolean,
    val location: String? = null,
    val reason: String? = null,
) {
    val quarantined: Boolean
        get() = copied && originalDeleted
}

data class ThreatHandlingResult<T>(
    val match: ScanMatch<T>,
    val quarantine: QuarantineResult,
)
