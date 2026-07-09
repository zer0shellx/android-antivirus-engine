package com.avengine.antivirus.domain.usecase

import com.avengine.antivirus.domain.model.ApkAnalysis
import com.avengine.antivirus.domain.ports.ApkAnalyzer
import com.avengine.antivirus.domain.ports.FileScanner

class AnalyzeApkUseCase<T>(
    private val fileScanner: FileScanner<T>,
    private val apkAnalyzer: ApkAnalyzer<T>,
    private val riskScorer: PermissionRiskScorer = PermissionRiskScorer(),
) {
    suspend fun analyze(target: T): List<ApkAnalysis<T>> =
        fileScanner.scan(target)
            .filter { it.fileName.endsWith(".apk", ignoreCase = true) }
            .mapNotNull { file ->
                apkAnalyzer.analyze(file)?.let { metadata ->
                    ApkAnalysis(
                        file = file,
                        metadata = metadata,
                        risk = riskScorer.score(metadata),
                    )
                }
            }
}
