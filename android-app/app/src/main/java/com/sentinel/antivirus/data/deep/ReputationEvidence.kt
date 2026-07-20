package com.sentinel.antivirus.data.deep

/**
 * What third-party engines say about this file's hash.
 *
 * Recovered from the cloud backend's VirusTotal lookup, not from the APK's
 * bytes, so it is keyed by hash and fetched once the hash is known — a sibling
 * to the local signature check rather than another parser.
 *
 * [checked] is the load-bearing field. False means the lookup did not happen —
 * no key configured, the backend was unreachable, the device offline — and the
 * counts are meaningless in that case. A scanner that read `malicious == 0` on
 * an unchecked result would report an app cleared that it never asked about,
 * which is the exact failure this flag exists to prevent.
 */
data class ReputationEvidence(
    val checked: Boolean = false,
    /** Engines that called the file malicious. */
    val malicious: Int = 0,
    /** Engines that called it suspicious. */
    val suspicious: Int = 0,
    /** Engines that called it clean. */
    val harmless: Int = 0,
    /** Engines that had no detection. */
    val undetected: Int = 0,
    /**
     * Domains and IPs the app contains that the cloud flagged as malicious.
     *
     * These come from a separate batch check of the statically-extracted
     * indicators, not from the file lookup, so an app whose own hash is unknown
     * can still be caught by the company it keeps — a C2 or phishing host baked
     * into its code that other samples are already known to talk to.
     */
    val flaggedIndicators: List<String> = emptyList()
) {
    /**
     * A consensus strong enough to convict on its own.
     *
     * One engine flagging a file is noise — engines disagree, and a single
     * heuristic detection is often a false positive on a repacked-but-benign
     * app. A handful agreeing is a different thing: it is the same kind of fact
     * as a local hash match, and is treated as one.
     */
    val knownMalicious: Boolean get() = checked && malicious >= STRONG_CONSENSUS

    /** At least one engine flagged it: worth weighing, not yet convicting. */
    val flagged: Boolean get() = checked && malicious >= 1

    /** The app carries a domain or IP the cloud knows to be malicious. */
    val hasFlaggedIndicator: Boolean get() = flaggedIndicators.isNotEmpty()

    companion object {
        val NONE = ReputationEvidence()

        /** Engines that must agree before a reputation result convicts alone. */
        const val STRONG_CONSENSUS = 5
    }
}
