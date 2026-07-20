package com.sentinel.antivirus.data.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.ByteArrayOutputStream

/**
 * Covers reading the queried name out of a DNS packet.
 *
 * Built from real DNS query bytes, since the byte layout is the whole point: a
 * 12-byte header, then length-prefixed labels ending in a zero. The parser reads
 * attacker-influenced input off the VPN, so the malformed cases — a length that
 * runs past the buffer, a missing terminator, a compression pointer — must each
 * return null rather than crash the service every connection flows through.
 */
class DnsPacketTest {

    /** A DNS query packet for [host], header + QNAME + QTYPE/QCLASS. */
    private fun query(host: String): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(ByteArray(12))                 // header (ignored by the parser)
        for (label in host.split('.')) {
            out.write(label.length)
            out.write(label.toByteArray(Charsets.US_ASCII))
        }
        out.write(0)                             // end of name
        out.write(byteArrayOf(0, 1, 0, 1))       // QTYPE=A, QCLASS=IN
        return out.toByteArray()
    }

    @Test
    fun `a normal query name is read`() {
        assertEquals("www.example.com", DnsPacket.queryName(query("www.example.com")))
    }

    @Test
    fun `a single-label name is read`() {
        assertEquals("localhost", DnsPacket.queryName(query("localhost")))
    }

    @Test
    fun `a deep subdomain is read`() {
        assertEquals("a.b.c.evil.com", DnsPacket.queryName(query("a.b.c.evil.com")))
    }

    // ---- malformed input must fail to null, never crash --------------------

    @Test
    fun `a packet with only a header yields null`() {
        assertNull(DnsPacket.queryName(ByteArray(12)))
    }

    @Test
    fun `a too-short packet yields null`() {
        assertNull(DnsPacket.queryName(ByteArray(5)))
    }

    @Test
    fun `a label length running past the buffer yields null`() {
        val packet = ByteArray(16)
        packet[12] = 60 // claims a 60-byte label in a 3-byte remainder

        assertNull(DnsPacket.queryName(packet))
    }

    @Test
    fun `a name with no terminating zero yields null`() {
        val out = ByteArrayOutputStream()
        out.write(ByteArray(12))
        out.write(3); out.write("abc".toByteArray())
        // no zero byte, no more data

        assertNull(DnsPacket.queryName(out.toByteArray()))
    }

    @Test
    fun `a compression pointer is refused`() {
        val out = ByteArrayOutputStream()
        out.write(ByteArray(12))
        out.write(0xC0); out.write(0x0C) // pointer, not valid in a question

        assertNull(DnsPacket.queryName(out.toByteArray()))
    }

    @Test
    fun `an empty buffer yields null`() {
        assertNull(DnsPacket.queryName(ByteArray(0)))
    }
}
