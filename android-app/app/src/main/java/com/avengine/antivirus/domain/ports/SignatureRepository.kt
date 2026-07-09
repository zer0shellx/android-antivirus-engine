package com.avengine.antivirus.domain.ports

import com.avengine.antivirus.domain.model.SignatureBundle

interface SignatureRepository {
    fun currentBundle(): SignatureBundle
    suspend fun refreshFromBackend(): SignatureBundle
}
