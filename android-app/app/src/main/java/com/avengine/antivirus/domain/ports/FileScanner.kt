package com.avengine.antivirus.domain.ports

import com.avengine.antivirus.domain.model.ScannedFile

interface FileScanner<T> {
    suspend fun scan(target: T): List<ScannedFile<T>>
}
