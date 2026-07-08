package com.avengine.antivirus.model

import kotlinx.serialization.Serializable

@Serializable
data class Signature(
    val sha256: String,
    val name: String,
    val category: String,
    val severity: String,
)

@Serializable
data class SignatureBundle(
    val version: Int,
    val signatures: List<Signature>,
)
