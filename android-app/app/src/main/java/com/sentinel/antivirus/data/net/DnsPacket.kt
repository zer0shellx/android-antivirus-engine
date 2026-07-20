package com.sentinel.antivirus.data.net

/**
 * Reads the queried name out of a DNS request packet.
 *
 * The firewall works at the DNS layer: before a phone connects to a server it
 * asks DNS for that server's address, and that query carries the hostname in the
 * clear. Reading it is how the filter learns "this app is about to reach
 * `c2.evil.com`" in time to stop it — cheaper and simpler than parsing every TCP
 * stream, and it catches the connection at the name, before a single byte flows.
 *
 * Parsed by hand, bounds-checked throughout, because a VPN feeds it whatever the
 * network sends: a malformed packet must yield null, never crash the service
 * that every connection now flows through.
 *
 * A DNS message is a 12-byte header then the question's QNAME — a run of
 * length-prefixed labels ending in a zero byte: `\x03www\x07example\x03com\x00`.
 */
object DnsPacket {

    private const val HEADER_SIZE = 12
    private const val MAX_NAME = 255

    /** The hostname in a DNS query, or null if it cannot be read. */
    fun queryName(packet: ByteArray): String? {
        if (packet.size <= HEADER_SIZE) return null

        val labels = StringBuilder()
        var pos = HEADER_SIZE
        var total = 0

        while (pos < packet.size) {
            val len = packet[pos].toInt() and 0xFF
            if (len == 0) {
                // End of name.
                return if (labels.isEmpty()) null else labels.toString()
            }
            // Compression pointers (top two bits set) do not appear in a query's
            // question section; treat one as malformed rather than chase it.
            if (len and 0xC0 != 0) return null

            pos++
            if (pos + len > packet.size) return null
            total += len + 1
            if (total > MAX_NAME) return null

            if (labels.isNotEmpty()) labels.append('.')
            for (i in 0 until len) {
                labels.append((packet[pos + i].toInt() and 0xFF).toChar())
            }
            pos += len
        }
        // Ran off the end without a terminating zero byte.
        return null
    }
}
