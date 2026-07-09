package com.avengine.antivirus.domain.model

data class Signature(
    val md5: String,
    val sha256: String,
    val name: String,
    val category: String,
    val severity: String,
)

data class SignatureBundle(
    val version: Int,
    val signatures: List<Signature>,
)
