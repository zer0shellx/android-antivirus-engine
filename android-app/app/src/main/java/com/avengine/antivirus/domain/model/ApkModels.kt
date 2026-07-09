package com.avengine.antivirus.domain.model

data class ApkMetadata(
    val packageName: String,
    val versionName: String?,
    val versionCode: Long,
    val targetSdkVersion: Int,
    val permissions: List<String>,
    val exportedComponents: List<ExportedComponent>,
)

data class ExportedComponent(
    val name: String,
    val type: String,
)

enum class RiskLevel {
    CLEAN,
    SUSPICIOUS,
    HIGH_RISK,
    MALICIOUS,
}

data class RiskVerdict(
    val level: RiskLevel,
    val riskScore: Int,
    val reasons: List<String>,
)

data class ApkAnalysis<T>(
    val file: ScannedFile<T>,
    val metadata: ApkMetadata,
    val risk: RiskVerdict,
)
