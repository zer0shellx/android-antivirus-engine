package com.sentinel.antivirus.data.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkBlocklistTest {
    private fun body(
        version: Int = 2,
        domains: String = "\"evil.test\"",
        ips: String = "\"45.9.1.2\""
    ) = """{"version":$version,"updated_at":"2026-07-22T00:00:00Z","domains":[$domains],"ips":[$ips]}"""

    @Test
    fun `valid newer bundle is accepted and normalized`() {
        val bundle = NetworkBlocklist.accept(1, body(domains = "\"C2.EVIL.TEST.\""))

        assertNotNull(bundle)
        assertEquals(2, bundle!!.version)
        assertEquals(setOf("c2.evil.test"), bundle.domains)
        assertEquals(setOf("45.9.1.2"), bundle.ips)
    }

    @Test
    fun `rollback is rejected`() {
        assertNull(NetworkBlocklist.accept(3, body(version = 2)))
    }

    @Test
    fun `positive version empty bundle is rejected`() {
        assertNull(NetworkBlocklist.accept(1, body(domains = "", ips = "")))
    }

    @Test
    fun `bootstrap empty version zero is accepted`() {
        assertNotNull(NetworkBlocklist.accept(0, body(version = 0, domains = "", ips = "")))
    }

    @Test
    fun `one invalid value rejects the whole bundle`() {
        assertNull(NetworkBlocklist.accept(1, body(domains = "\"evil.test\",\"-bad.test\"")))
        assertNull(NetworkBlocklist.accept(1, body(ips = "\"999.1.1.1\"")))
    }

    @Test
    fun `accepted domains drive exact and subdomain filtering`() {
        val bundle = NetworkBlocklist.accept(0, body())!!
        val filter = NetworkFilter(NetworkFilter.SEED_BLOCKLIST + bundle.domains, bundle.ips)

        assertTrue(filter.shouldBlock("c2.evil.test"))
        assertTrue(filter.shouldBlockIp("45.9.1.2"))
        assertFalse(filter.shouldBlock("example.com"))
    }
}
