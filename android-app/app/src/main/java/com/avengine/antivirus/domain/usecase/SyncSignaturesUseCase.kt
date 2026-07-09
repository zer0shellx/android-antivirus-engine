package com.avengine.antivirus.domain.usecase

import com.avengine.antivirus.domain.model.SignatureBundle
import com.avengine.antivirus.domain.ports.SignatureRepository

class SyncSignaturesUseCase(
    private val signatureRepository: SignatureRepository,
) {
    suspend fun sync(): SignatureBundle = signatureRepository.refreshFromBackend()
}
