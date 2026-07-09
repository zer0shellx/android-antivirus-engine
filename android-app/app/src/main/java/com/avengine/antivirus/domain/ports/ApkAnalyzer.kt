package com.avengine.antivirus.domain.ports

import com.avengine.antivirus.domain.model.ApkMetadata
import com.avengine.antivirus.domain.model.ScannedFile

interface ApkAnalyzer<T> {
    suspend fun analyze(file: ScannedFile<T>): ApkMetadata?
}
