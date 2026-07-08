package com.avengine.antivirus

import android.content.Context
import com.avengine.antivirus.model.SignatureBundle
import com.avengine.antivirus.network.ApiClient
import kotlinx.serialization.json.Json

/**
 * Local signature cache, seeded from the bundled assets and refreshable from the backend.
 *
 * The bundled assets/signatures.json is generated from signatures/signatures.yaml (see the
 * generate.py script at the repo root) so the app and backend always start from the same
 * source signatures.
 */
class SignatureRepository(private val context: Context) {

    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val json = Json { ignoreUnknownKeys = true }

    fun currentBundle(): SignatureBundle {
        val cached = prefs.getString(KEY_BUNDLE, null)
        if (cached != null) {
            return json.decodeFromString(cached)
        }
        val bundled = context.assets.open("signatures.json").bufferedReader().use { it.readText() }
        prefs.edit().putString(KEY_BUNDLE, bundled).apply()
        return json.decodeFromString(bundled)
    }

    suspend fun refreshFromBackend(): SignatureBundle {
        val remote = ApiClient.service.getSignatures()
        val local = currentBundle()
        if (remote.version != local.version) {
            prefs.edit().putString(KEY_BUNDLE, json.encodeToString(SignatureBundle.serializer(), remote)).apply()
        }
        return remote
    }

    companion object {
        private const val PREFS_NAME = "avengine_signatures"
        private const val KEY_BUNDLE = "bundle_json"
    }
}
