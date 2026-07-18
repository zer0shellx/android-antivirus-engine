package com.sentinel.antivirus.data

/**
 * Foreground / declared-service analyzer (project feature #4).
 *
 * A service is not suspicious just because it exists — it is suspicious when
 * what it does doesn't match what the app is for. A messaging app running a
 * microphone service is expected; a *flashlight* running one is not. This
 * analyzer classifies each declared service by its foreground type, export and
 * permission-guard status, and cross-checks it against the app's apparent
 * purpose, producing a per-service verdict with a human-readable reason.
 */
object ServiceAnalyzer {

    /** One analyzed service. [severity] is "high" | "medium" | "low" | "clean". */
    data class Finding(
        val serviceName: String,
        val type: String,
        val exported: Boolean,
        val requires: List<String>,
        val severity: String,
        val reason: String
    ) {
        val suspicious: Boolean get() = severity == "high" || severity == "medium"
    }

    private val RANK = mapOf("high" to 3, "medium" to 2, "low" to 1, "clean" to 0)

    /**
     * Keyword -> the category label used in reasons. If an app's name or package
     * contains one of these, it is a "simple utility" that has no honest reason
     * to hold a camera / microphone / location foreground service.
     */
    private val UTILITY = linkedMapOf(
        "flashlight" to "flashlight", "torch" to "flashlight", "lantern" to "flashlight",
        "calculator" to "calculator", "wallpaper" to "wallpaper", "keyboard" to "keyboard",
        "cleaner" to "cleaner", "booster" to "booster", "optimizer" to "optimizer",
        "battery" to "battery", "compass" to "compass", "ruler" to "ruler",
        "notepad" to "notes", "notes" to "notes", "memo" to "notes",
        "alarm" to "clock", "stopwatch" to "clock", "clock" to "clock",
        "qr" to "QR-code", "barcode" to "barcode", "emoji" to "keyboard",
        "sticker" to "sticker", "theme" to "theme", "launcher" to "launcher"
    )

    /** The simple-utility category an app looks like, or null. */
    private fun utilityCategory(app: AppInfo): String? {
        val hay = (app.name + " " + app.pkg).lowercase()
        return UTILITY.entries.firstOrNull { hay.contains(it.key) }?.value
    }

    /** Analyze every declared service on an app. */
    fun analyze(app: AppInfo): List<Finding> {
        val util = utilityCategory(app)
        return app.services.map { classify(it, util) }
    }

    private fun classify(s: ServiceInfo, util: String?): Finding {
        val t = s.type.lowercase()
        val cam = t.contains("camera")
        val mic = t.contains("microphone")
        val loc = t.contains("location")
        val connected = t.contains("connected")
        val camMic = cam || mic
        val sensor = when {
            cam && mic -> "camera + microphone"
            cam -> "camera"
            mic -> "microphone"
            else -> ""
        }

        val (severity, reason) = when {
            util != null && camMic ->
                "high" to "A $util app is running a background $sensor service — there is no honest reason for that."
            util != null && loc ->
                "high" to "A $util app tracks location in the background — unexpected for its category."
            util != null && (t.contains("accessibility") || connected) ->
                "high" to "A $util app runs a persistent ${s.type} service — a common malware pattern."
            s.exported && camMic ->
                "high" to "Exported $sensor service — another app on the device can start it."
            camMic ->
                "medium" to "Keeps a $sensor service alive in the background."
            s.exported && s.perms.isEmpty() ->
                "medium" to "Exported with no permission guard — an open attack surface."
            connected && s.exported ->
                "medium" to "Exported connected-device service."
            loc ->
                "low" to "Runs a background location service."
            else ->
                "clean" to "Standard ${s.type} service."
        }
        return Finding(s.name, s.type, s.exported, s.perms, severity, reason)
    }

    // ---- aggregate helpers ------------------------------------------------

    fun findings(app: AppInfo): List<Finding> = analyze(app)

    fun isSuspicious(app: AppInfo): Boolean = analyze(app).any { it.suspicious }

    /** Highest severity across the app's services, or "clean" if it has none. */
    fun worstSeverity(app: AppInfo): String =
        analyze(app).maxByOrNull { RANK[it.severity] ?: 0 }?.severity ?: "clean"

    fun rank(severity: String): Int = RANK[severity] ?: 0

    /** Total number of services flagged suspicious across a set of apps. */
    fun flaggedServiceCount(apps: List<AppInfo>): Int =
        apps.sumOf { analyze(it).count { f -> f.suspicious } }
}
