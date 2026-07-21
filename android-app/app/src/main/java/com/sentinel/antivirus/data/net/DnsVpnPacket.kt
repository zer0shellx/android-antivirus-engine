package com.sentinel.antivirus.data.net

/** Pure packet helpers used by the DNS-only VPN and its local unit tests. */
object DnsVpnPacket {
    data class Query(
        val sourceAddress: ByteArray,
        val destinationAddress: ByteArray,
        val sourcePort: Int,
        val destinationPort: Int,
        val dns: ByteArray
    )

    fun parseQuery(packet: ByteArray, length: Int): Query? {
        if (length !in 28..packet.size) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (version != 4 || ihl < 20 || length < ihl + 8) return null
        if ((packet[9].toInt() and 0xFF) != 17) return null

        val udpLength = u16(packet, ihl + 4)
        if (udpLength < 8 || ihl + udpLength > length) return null
        val destinationPort = u16(packet, ihl + 2)
        if (destinationPort != 53) return null

        return Query(
            sourceAddress = packet.copyOfRange(12, 16),
            destinationAddress = packet.copyOfRange(16, 20),
            sourcePort = u16(packet, ihl),
            destinationPort = destinationPort,
            dns = packet.copyOfRange(ihl + 8, ihl + udpLength)
        )
    }

    /** A standards-compliant negative answer that preserves the original question. */
    fun refusedResponse(query: ByteArray): ByteArray? {
        if (query.size < 12 || DnsPacket.queryName(query) == null) return null
        return query.copyOf().apply {
            this[2] = ((this[2].toInt() and 0x79) or 0x80).toByte() // response, no truncation
            this[3] = ((this[3].toInt() and 0xF0) or 0x05).toByte() // REFUSED
            for (i in 6 until 12) this[i] = 0 // no answer/authority/additional records
        }
    }

    /** Wrap a DNS response as an inbound IPv4/UDP packet for the TUN interface. */
    fun responsePacket(query: Query, dnsResponse: ByteArray): ByteArray? {
        val totalLength = 20 + 8 + dnsResponse.size
        if (dnsResponse.size < 12 || totalLength > 65_535) return null
        val out = ByteArray(totalLength)
        out[0] = 0x45
        put16(out, 2, totalLength)
        out[6] = 0x40 // don't fragment
        out[8] = 64
        out[9] = 17
        query.destinationAddress.copyInto(out, 12)
        query.sourceAddress.copyInto(out, 16)

        put16(out, 20, query.destinationPort)
        put16(out, 22, query.sourcePort)
        put16(out, 24, 8 + dnsResponse.size)
        dnsResponse.copyInto(out, 28)

        put16(out, 10, checksum(out, 0, 20))
        val pseudo = ByteArray(12 + 8 + dnsResponse.size)
        out.copyOfRange(12, 20).copyInto(pseudo)
        pseudo[9] = 17
        put16(pseudo, 10, 8 + dnsResponse.size)
        out.copyOfRange(20, out.size).copyInto(pseudo, 12)
        val udpChecksum = checksum(pseudo, 0, pseudo.size)
        put16(out, 26, if (udpChecksum == 0) 0xFFFF else udpChecksum)
        return out
    }

    private fun u16(bytes: ByteArray, offset: Int): Int =
        ((bytes[offset].toInt() and 0xFF) shl 8) or (bytes[offset + 1].toInt() and 0xFF)

    private fun put16(bytes: ByteArray, offset: Int, value: Int) {
        bytes[offset] = (value ushr 8).toByte()
        bytes[offset + 1] = value.toByte()
    }

    private fun checksum(bytes: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += ((bytes[i].toInt() and 0xFF) shl 8) or (bytes[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) sum += (bytes[i].toInt() and 0xFF) shl 8
        while (sum ushr 16 != 0L) sum = (sum and 0xFFFF) + (sum ushr 16)
        return sum.inv().toInt() and 0xFFFF
    }
}
