package com.avengine.antivirus

import android.content.Context
import android.provider.Settings
import com.avengine.antivirus.model.ScanMatch
import com.avengine.antivirus.network.ApiClient
import com.avengine.antivirus.network.DetectionReport

/**
 * Reports a detection to the backend: hash + metadata only, never file content
 * (matches the "privacy-first telemetry" goal in the project spec).
 */
class TelemetryClient(private val context: Context) {

    private val deviceId: String by lazy {
        Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID) ?: "unknown-device"
    }

    suspend fun report(match: ScanMatch, verdict: String = "quarantined") {
        runCatching {
            ApiClient.service.postTelemetry(
                DetectionReport(
                    device_id = deviceId,
                    sha256 = match.signature.sha256,
                    name = match.signature.name,
                    category = match.signature.category,
                    severity = match.signature.severity,
                    verdict = verdict,
                )
            )
        }
    }
}
