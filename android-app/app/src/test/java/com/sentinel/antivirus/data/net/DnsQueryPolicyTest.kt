package com.sentinel.antivirus.data.net

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class DnsQueryPolicyTest {
    private fun query(host: String): ByteArray {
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

    @Test
    fun `ordinary domain is forwarded and returned`() {
        val upstream = byteArrayOf(1, 2, 3)
        var forwarded = false
        val result = DnsQueryPolicy.resolve(query("example.com"), NetworkFilter()) {
            forwarded = true
            upstream
        }

        assertTrue(forwarded)
        assertTrue(result is DnsQueryPolicy.Result.Respond)
        assertArrayEquals(upstream, (result as DnsQueryPolicy.Result.Respond).dns)
    }

    @Test
    fun `listed domain is refused without contacting upstream`() {
        var forwarded = false
        val result = DnsQueryPolicy.resolve(
            query("c2.evil.test"),
            NetworkFilter(blockedDomains = setOf("evil.test"))
        ) {
            forwarded = true
            it
        }

        assertFalse(forwarded)
        val response = (result as DnsQueryPolicy.Result.Respond).dns
        assertEquals(5, response[3].toInt() and 0x0F)
    }

    @Test
    fun `uninspectable query is forwarded rather than treated as blocked`() {
        val malformed = ByteArray(12)
        var forwarded = false
        val result = DnsQueryPolicy.resolve(malformed, NetworkFilter(setOf("evil.test"))) {
            forwarded = true
            byteArrayOf(9)
        }

        assertTrue(forwarded)
        assertTrue(result is DnsQueryPolicy.Result.Respond)
    }

    @Test
    fun `upstream failure requests vpn shutdown to restore normal dns`() {
        val result = DnsQueryPolicy.resolve(query("example.com"), NetworkFilter()) { null }

        assertEquals(DnsQueryPolicy.Result.DisableVpn, result)
    }
}
