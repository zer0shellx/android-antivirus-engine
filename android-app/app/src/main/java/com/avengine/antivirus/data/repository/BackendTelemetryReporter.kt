package com.avengine.antivirus.data.repository

import android.content.Context
import android.net.Uri
import android.provider.Settings
import com.avengine.antivirus.data.network.ApiClient
import com.avengine.antivirus.data.network.ApiService
import com.avengine.antivirus.data.network.DetectionReport
import com.avengine.antivirus.domain.model.ScanMatch
import com.avengine.antivirus.domain.ports.TelemetryReporter

class BackendTelemetryReporter(
    private val context: Context,
    private val apiService: ApiService = ApiClient.service,
) : TelemetryReporter<Uri> {

    private val deviceId: String by lazy {
        Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
            ?: "unknown-device"
    }

    override suspend fun report(match: ScanMatch<Uri>, verdict: String) {
        runCatching {
            apiService.postTelemetry(
                DetectionReport(
                    device_id = deviceId,
                    md5 = match.file.md5,
                    sha256 = match.file.sha256,
                    file_name = match.file.fileName,
                    matched_hash_type = match.matchedHashType,
                    name = match.signature.name,
                    category = match.signature.category,
                    severity = match.signature.severity,
                    verdict = verdict,
                )
            )
        }
    }
}
