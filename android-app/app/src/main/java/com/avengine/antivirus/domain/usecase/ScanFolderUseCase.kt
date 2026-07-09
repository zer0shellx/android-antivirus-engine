package com.avengine.antivirus.domain.usecase

import com.avengine.antivirus.domain.model.ScanMatch
import com.avengine.antivirus.domain.ports.FileScanner
import com.avengine.antivirus.domain.ports.SignatureRepository

class ScanFolderUseCase<T>(
    private val signatureRepository: SignatureRepository,
    private val fileScanner: FileScanner<T>,
) {
    suspend fun scan(target: T): List<ScanMatch<T>> {
        val signatures = signatureRepository.currentBundle().signatures
        val bySha256 = signatures.associateBy { it.sha256 }
        val byMd5 = signatures.filter { it.md5.isNotBlank() }.associateBy { it.md5 }

        return fileScanner.scan(target).mapNotNull { file ->
            bySha256[file.sha256]?.let { signature ->
                return@mapNotNull ScanMatch(
                    file = file,
                    signature = signature,
                    matchedHashType = "sha256",
                )
            }
            byMd5[file.md5]?.let { signature ->
                return@mapNotNull ScanMatch(
                    file = file,
                    signature = signature,
                    matchedHashType = "md5",
                )
            }
            null
        }
    }
}
