package com.sentinel.antivirus.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LinkScannerTest {

    @Test
    fun `plain https domain looks safe`() {
        val r = LinkScanner.scan("https://www.google.com")
        assertEquals("Looks safe", r.verdict)
    }

    @Test
    fun `http plus apk download plus bad tld is dangerous`() {
        val r = LinkScanner.scan("http://free-gift.tk/login/update.apk")
        assertTrue("expected high score, got ${r.score}", r.score >= 60)
        assertEquals("Dangerous", r.verdict)
    }

    @Test
    fun `raw IP host is flagged`() {
        val r = LinkScanner.scan("http://192.168.0.1/account")
        assertTrue(r.signals.any { it.label.contains("IP") && it.hit })
    }

    @Test
    fun `embedded credentials are flagged`() {
        val r = LinkScanner.scan("http://user@evil.example.com/")
        assertTrue(r.signals.any { it.label.contains("credentials") && it.hit })
    }

    @Test
    fun `domain without a scheme is accepted as https`() {
        val r = LinkScanner.scan("example.com/account")
        assertTrue(r.valid)
        assertEquals("https://example.com/account", r.url)
        assertFalse(r.signals.first { it.label.contains("HTTPS") }.hit)
    }

    @Test
    fun `plain text is rejected instead of called safe`() {
        val r = LinkScanner.scan("not a link")
        assertFalse(r.valid)
        assertEquals("Invalid link", r.verdict)
    }

    @Test
    fun `score is capped at 100`() {
        val r = LinkScanner.scan("http://user@1.2.3.4/login/verify/bank/update.apk.exe?x=" + "a".repeat(120))
        assertTrue(r.score <= 100)
    }
}
