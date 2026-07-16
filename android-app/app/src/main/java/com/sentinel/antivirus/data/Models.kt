package com.sentinel.antivirus.data

/** A declared (foreground) service inside an installed application. */
data class ServiceInfo(
    val name: String,
    val type: String,
    val exported: Boolean,
    val perms: List<String>,
    val flag: Boolean = false
)

/** VirusTotal detection counts. */
data class Vt(val m: Int, val s: Int)

/** A single installed application and everything the analyzers know about it. */
data class AppInfo(
    val id: String,
    val name: String,
    val pkg: String,
    val ver: String,
    val installed: String,
    val updated: String,
    val installer: String,
    val system: Boolean,
    val target: Int,
    val min: Int,
    val size: String,
    val iconBg: Long,
    val perms: List<String>,
    val services: List<ServiceInfo>,
    val vendors: List<Pair<String, String>>,
    val vt: Vt,
    /** Absolute path to the base APK, used to compute the SHA-256 signature. */
    val sourceDir: String? = null
) {
    /** Risk score is computed lazily by [RiskEngine]; carried here for sorted lists. */
    var score: Int = 0
    val letter: String get() = name.take(1).uppercase()
}

/** A weighted behavior indicator that contributes points to the risk score. */
data class Weight(
    val label: String,
    val pts: Int,
    val test: (AppInfo) -> Boolean
)
