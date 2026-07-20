package com.sentinel.antivirus.data.net

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Covers the firewall's block-or-allow decision.
 *
 * The governing rule is fail-open: block only a positively-named bad host, allow
 * everything else. So the negative cases carry the weight here — an empty
 * blocklist blocks nothing, an unrelated look-alike domain is not caught, and an
 * unknown host passes. A firewall that over-blocks breaks the phone and gets
 * turned off, which protects no one.
 */
class NetworkFilterTest {

    @Test
    fun `an empty filter blocks nothing`() {
        val filter = NetworkFilter()

        assertFalse(filter.shouldBlock("anything.com"))
        assertFalse(filter.shouldBlockIp("1.2.3.4"))
    }

    @Test
    fun `an exact domain match is blocked`() {
        val filter = NetworkFilter(blockedDomains = setOf("evil.com"))

        assertTrue(filter.shouldBlock("evil.com"))
    }

    @Test
    fun `a subdomain of a blocked domain is blocked`() {
        // c2.evil.com is the same infrastructure as evil.com.
        val filter = NetworkFilter(blockedDomains = setOf("evil.com"))

        assertTrue(filter.shouldBlock("c2.evil.com"))
        assertTrue(filter.shouldBlock("deep.nested.c2.evil.com"))
    }

    @Test
    fun `a look-alike domain is not caught`() {
        // notevil.com must not be blocked by an evil.com entry -- the match is on
        // label boundaries, not substrings.
        val filter = NetworkFilter(blockedDomains = setOf("evil.com"))

        assertFalse(filter.shouldBlock("notevil.com"))
        assertFalse(filter.shouldBlock("evil.com.safe.org"))
    }

    @Test
    fun `matching ignores case and a trailing dot`() {
        val filter = NetworkFilter(blockedDomains = setOf("Evil.COM"))

        assertTrue(filter.shouldBlock("C2.evil.com."))
    }

    @Test
    fun `a parent of a blocked subdomain is not blocked`() {
        // Blocking c2.evil.com must not block evil.com or com.
        val filter = NetworkFilter(blockedDomains = setOf("c2.evil.com"))

        assertTrue(filter.shouldBlock("c2.evil.com"))
        assertFalse(filter.shouldBlock("evil.com"))
        assertFalse(filter.shouldBlock("com"))
    }

    @Test
    fun `an ip on the list is blocked and others are not`() {
        val filter = NetworkFilter(blockedIps = setOf("45.9.1.2"))

        assertTrue(filter.shouldBlockIp("45.9.1.2"))
        assertFalse(filter.shouldBlockIp("8.8.8.8"))
    }

    @Test
    fun `an empty or blank host is never blocked`() {
        val filter = NetworkFilter(blockedDomains = setOf("evil.com"))

        assertFalse(filter.shouldBlock(""))
        assertFalse(filter.shouldBlock("   "))
    }
}
