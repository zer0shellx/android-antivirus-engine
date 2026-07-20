package com.sentinel.antivirus.data.net

/**
 * Decides whether a connection should be blocked.
 *
 * This is the brain of the network-protection layer, kept entirely separate from
 * the VPN plumbing that feeds it — so the one part that decides "block or allow"
 * can be tested exhaustively without a device, while the risky business of
 * sitting in the traffic path stays behind [VpnFirewallService].
 *
 * The rule that governs everything here is **fail open**: the filter blocks only
 * a host it can positively name as bad, and passes everything else. A firewall
 * that guessed would eventually block something a user needed, and a security
 * tool that breaks the phone's connectivity is one the user disables. So the
 * blocklist is explicit, and the default is always allow.
 */
class NetworkFilter(
    blockedDomains: Set<String> = emptySet(),
    blockedIps: Set<String> = emptySet()
) {
    // Normalised once, so matching is a lowercase set lookup.
    private val domains: Set<String> = blockedDomains.mapTo(HashSet()) { it.trim().lowercase().removeSuffix(".") }
    private val ips: Set<String> = blockedIps.mapTo(HashSet()) { it.trim() }

    /**
     * True when [host] is on the blocklist, itself or as a subdomain.
     *
     * Blocking `evil.com` blocks `c2.evil.com` too, since a malicious domain's
     * subdomains are the same infrastructure. Matching walks up the labels, so
     * an unrelated `notevil.com` is never caught by an `evil.com` entry.
     */
    fun shouldBlock(host: String): Boolean {
        if (domains.isEmpty()) return false
        val h = host.trim().lowercase().removeSuffix(".")
        if (h.isEmpty()) return false
        if (h in domains) return true
        // Walk parent domains: a.b.evil.com -> b.evil.com -> evil.com.
        var idx = h.indexOf('.')
        while (idx in 0 until h.length - 1) {
            if (h.substring(idx + 1) in domains) return true
            idx = h.indexOf('.', idx + 1)
        }
        return false
    }

    fun shouldBlockIp(ip: String): Boolean = ip.trim() in ips

    val blockedDomainCount: Int get() = domains.size
    val blockedIpCount: Int get() = ips.size

    companion object {
        /**
         * A small bundled seed of known-bad hosts, so the firewall does something
         * useful before any reputation data arrives. In deployment this is joined
         * with the cloud-flagged indicators the reputation layer already returns.
         */
        val SEED_BLOCKLIST = setOf(
            // Placeholder sinkhole/example entries; real feeds replace these.
            "malware-c2.example",
            "phishing-login.example"
        )
    }
}
