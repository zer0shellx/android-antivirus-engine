package com.sentinel.antivirus.data.net

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.ByteArrayOutputStream

class DnsVpnPacketTest {
    private fun dnsQuery(host: String): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
        host.split('.').forEach { label ->
            out.write(label.length)
            out.write(label.toByteArray(Charsets.US_ASCII))
        }
        out.write(0)
        out.write(byteArrayOf(0, 1, 0, 1))
        return out.toByteArray()
    }

    private fun ipv4Udp(dns: ByteArray): ByteArray = ByteArray(28 + dns.size).apply {
        this[0] = 0x45
        val total = size
        this[2] = (total ushr 8).toByte(); this[3] = total.toByte()
        this[9] = 17
        byteArrayOf(10, 111, 222.toByte(), 1).copyInto(this, 12)
        byteArrayOf(10, 111, 222.toByte(), 2).copyInto(this, 16)
        this[20] = 0xCF.toByte(); this[21] = 0x08 // source port 53000
        this[23] = 53
        val udpLength = 8 + dns.size
        this[24] = (udpLength ushr 8).toByte(); this[25] = udpLength.toByte()
        dns.copyInto(this, 28)
    }

    @Test
    fun `parses dns query from tun packet`() {
        val dns = dnsQuery("evil.example")
        val parsed = DnsVpnPacket.parseQuery(ipv4Udp(dns), 28 + dns.size)
        assertNotNull(parsed)
        assertEquals(53000, parsed!!.sourcePort)
        assertArrayEquals(dns, parsed.dns)
    }

    @Test
    fun `refused answer preserves id and question`() {
        val query = dnsQuery("evil.example")
        val response = DnsVpnPacket.refusedResponse(query)!!
        assertEquals(0x12, response[0].toInt())
        assertEquals(0x34, response[1].toInt())
        assertEquals(5, response[3].toInt() and 0x0F)
        assertEquals("evil.example", DnsPacket.queryName(response))
    }

    @Test
    fun `response swaps addresses and ports`() {
        val parsed = DnsVpnPacket.parseQuery(ipv4Udp(dnsQuery("example.com")), 57)!!
        val packet = DnsVpnPacket.responsePacket(parsed, dnsQuery("example.com"))!!
        assertArrayEquals(byteArrayOf(10, 111, 222.toByte(), 2), packet.copyOfRange(12, 16))
        assertArrayEquals(byteArrayOf(10, 111, 222.toByte(), 1), packet.copyOfRange(16, 20))
        assertEquals(53, ((packet[20].toInt() and 0xFF) shl 8) or (packet[21].toInt() and 0xFF))
        assertEquals(53000, ((packet[22].toInt() and 0xFF) shl 8) or (packet[23].toInt() and 0xFF))
    }

    @Test
    fun `non dns udp is ignored`() {
        val packet = ipv4Udp(dnsQuery("example.com"))
        packet[23] = 80
        assertNull(DnsVpnPacket.parseQuery(packet, packet.size))
    }
}
