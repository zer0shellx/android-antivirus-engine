package com.avengine.antivirus.network

import com.avengine.antivirus.model.SignatureBundle
import kotlinx.serialization.Serializable
import retrofit2.http.Body
import retrofit2.http.GET
import retrofit2.http.POST

@Serializable
data class DetectionReport(
    val device_id: String,
    val sha256: String,
    val name: String,
    val category: String,
    val severity: String,
    val verdict: String = "quarantined",
)

@Serializable
data class TelemetryAck(
    val id: Long,
    val status: String,
)

interface ApiService {
    @GET("signatures")
    suspend fun getSignatures(): SignatureBundle

    @POST("telemetry")
    suspend fun postTelemetry(@Body detection: DetectionReport): TelemetryAck
}
