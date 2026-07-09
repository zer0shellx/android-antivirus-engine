package com.avengine.antivirus.data.repository

import android.content.Context
import com.avengine.antivirus.data.network.ApiClient
import com.avengine.antivirus.data.network.ApiService
import com.avengine.antivirus.data.network.SignatureBundleDto
import com.avengine.antivirus.data.network.SignatureDto
import com.avengine.antivirus.domain.model.Signature
import com.avengine.antivirus.domain.model.SignatureBundle
import com.avengine.antivirus.domain.ports.SignatureRepository
import kotlinx.serialization.json.Json

class AndroidSignatureRepository(
    private val context: Context,
    private val apiService: ApiService = ApiClient.service,
) : SignatureRepository {

    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val json = Json { ignoreUnknownKeys = true }

    override fun currentBundle(): SignatureBundle {
        val cached = prefs.getString(KEY_BUNDLE, null)
        if (cached != null) {
            return json.decodeFromString(SignatureBundleDto.serializer(), cached).toDomain()
        }

        val bundled = context.assets.open("signatures.json").bufferedReader().use { it.readText() }
        prefs.edit().putString(KEY_BUNDLE, bundled).apply()
        return json.decodeFromString(SignatureBundleDto.serializer(), bundled).toDomain()
    }

    override suspend fun refreshFromBackend(): SignatureBundle {
        val remote = apiService.getSignatures()
        val local = currentBundle()
        if (remote.version != local.version) {
            prefs.edit()
                .putString(KEY_BUNDLE, json.encodeToString(SignatureBundleDto.serializer(), remote))
                .apply()
        }
        return remote.toDomain()
    }

    private fun SignatureBundleDto.toDomain(): SignatureBundle =
        SignatureBundle(version = version, signatures = signatures.map { it.toDomain() })

    private fun SignatureDto.toDomain(): Signature =
        Signature(
            md5 = md5,
            sha256 = sha256,
            name = name,
            category = category,
            severity = severity,
        )

    companion object {
        private const val PREFS_NAME = "avengine_signatures"
        private const val KEY_BUNDLE = "bundle_json"
    }
}
