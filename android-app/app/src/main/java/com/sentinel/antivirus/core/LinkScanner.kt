package com.sentinel.antivirus.core

import java.net.URI
import java.util.Locale

/**
 * Deterministic, offline heuristic URL scanner. It inspects the link's
 * structure for common phishing / malware-distribution signals and produces a
 * weighted risk score — the same behavior-based philosophy as the app engine,
 * with no network call required.
 */
object LinkScanner {

    private const val GR = 0xFF34D399.toInt()
    private const val AM = 0xFFFBBF24.toInt()
    private const val RD = 0xFFF87171.toInt()

    data class Signal(val label: String, val hit: Boolean, val pts: Int)
    data class Result(
        val url: String,
        val score: Int,
        val verdict: String,
        val color: Int,
        val ratioLabel: String,
        val signals: List<Signal>,
        val valid: Boolean = true
    )

    private val SHORTENERS = listOf("bit.ly", "tinyurl.com", "t.co", "is.gd", "goo.gl", "ow.ly", "cutt.ly", "rb.gy")
    private val BAD_TLDS = listOf(".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".zip", ".mov", ".country")
    private val KEYWORDS = listOf("login", "verify", "secure", "account", "update", "bank", "wallet", "confirm", "free", "gift", "bonus", "password")

    fun scan(rawInput: String): Result {
        val url = rawInput.trim()
        val candidate = if (url.contains("://")) url else "https://$url"
        val parsed = runCatching { URI(candidate) }.getOrNull()
        val scheme = parsed?.scheme?.lowercase(Locale.ROOT)
        val host = parsed?.host?.lowercase(Locale.ROOT)?.removeSuffix(".")
        if (url.isEmpty() || scheme !in setOf("http", "https") || host.isNullOrEmpty()) {
            return Result(url, 0, "Invalid link", RD, "Enter a web address", emptyList(), valid = false)
        }
        val lower = candidate.lowercase(Locale.ROOT)
        val ipHost = Regex("""^\d{1,3}(\.\d{1,3}){3}(:\d+)?$""").matches(host)
        val dotCount = host.count { it == '.' }

        val signals = listOf(
            Signal("No HTTPS encryption", scheme != "https", 18),
            Signal("Raw IP address host", ipHost, 22),
            Signal("URL shortener (hidden destination)", SHORTENERS.any { host == it || host.endsWith(".$it") }, 15),
            Signal("High-risk top-level domain", BAD_TLDS.any { host.endsWith(it) }, 16),
            Signal("Phishing keywords in link", KEYWORDS.any { lower.contains(it) }, 14),
            Signal("Direct app / executable download", lower.contains(".apk") || lower.contains(".exe") || lower.contains(".msi"), 25),
            Signal("Embedded credentials ('@')", parsed.rawUserInfo != null, 20),
            Signal("Punycode / look-alike domain", host.contains("xn--"), 18),
            Signal("Excessive subdomains", dotCount >= 4, 10),
            Signal("Unusually long URL", url.length > 90, 8)
        )

        var score = 2
        signals.forEach { if (it.hit) score += it.pts }
        score = score.coerceAtMost(100)

        val (verdict, color) = when {
            score >= 60 -> "Dangerous" to RD
            score >= 30 -> "Suspicious" to AM
            else -> "Looks safe" to GR
        }
        val hits = signals.count { it.hit }
        return Result(candidate, score, verdict, color, "$hits/${signals.size} risk signals", signals)
    }
}
