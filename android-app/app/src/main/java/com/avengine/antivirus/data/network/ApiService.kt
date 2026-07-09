package com.avengine.antivirus.data.network

import kotlinx.serialization.Serializable
import retrofit2.http.Body
import retrofit2.http.GET
import retrofit2.http.POST

@Serializable
data class SignatureDto(
    val md5: String = "",
    val sha256: String,
    val name: String,
    val category: String,
    val severity: String,
)

@Serializable
data class SignatureBundleDto(
    val version: Int,
    val signatures: List<SignatureDto>,
)

@Serializable
data class DetectionReport(
    val device_id: String,
    val md5: String,
    val sha256: String,
    val file_name: String,
    val matched_hash_type: String,
    val name: String,
    val category: String,
    val severity: String,
    val verdict: String,
)

@Serializable
data class TelemetryAck(
    val id: Long,
    val status: String,
)

interface ApiService {
    @GET("signatures")
    suspend fun getSignatures(): SignatureBundleDto

    @POST("telemetry")
    suspend fun postTelemetry(@Body detection: DetectionReport): TelemetryAck
}
