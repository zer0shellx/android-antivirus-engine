package com.sentinel.antivirus.data.net

/**
 * Pure decision layer between a parsed VPN packet and DNS transport.
 *
 * Unknown or malformed names are forwarded unchanged: inability to inspect a
 * query is not evidence that it is malicious. If forwarding itself fails, the
 * caller must tear down the DNS-only VPN so Android restores its normal resolver.
 */
object DnsQueryPolicy {
    sealed interface Result {
        data class Respond(val dns: ByteArray) : Result
        data object DisableVpn : Result
    }

    fun resolve(
        query: ByteArray,
        filter: NetworkFilter,
        forward: (ByteArray) -> ByteArray?
    ): Result {
        val host = DnsPacket.queryName(query)
        if (host != null && filter.shouldBlock(host)) {
            val refused = DnsVpnPacket.refusedResponse(query)
            if (refused != null) return Result.Respond(refused)
        }

        return forward(query)?.let(Result::Respond) ?: Result.DisableVpn
    }
}
