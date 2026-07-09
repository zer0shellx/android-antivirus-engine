package com.avengine.antivirus.data.network

import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import retrofit2.Retrofit
import retrofit2.converter.kotlinx.serialization.asConverterFactory

object ApiClient {
    // 10.0.2.2 is the special alias the Android emulator uses to reach the host
    // machine's localhost. Use your laptop LAN IP when testing on a real phone.
    private const val BASE_URL = "http://10.0.2.2:8123/"

    private val json = Json { ignoreUnknownKeys = true }

    val service: ApiService by lazy {
        Retrofit.Builder()
            .baseUrl(BASE_URL)
            .addConverterFactory(json.asConverterFactory("application/json".toMediaType()))
            .build()
            .create(ApiService::class.java)
    }
}
