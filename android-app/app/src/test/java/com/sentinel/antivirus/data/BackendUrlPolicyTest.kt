package com.sentinel.antivirus.data

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Pins the cleartext rule to `res/xml/network_security_config.xml`. The two are
 * enforced in different places — the platform blocks the connection, this only
 * explains why — so they have to agree, or Settings would promise a URL works
 * and sync would then fail as "unreachable".
 */
class BackendUrlPolicyTest {

    @Test
    fun `https is always allowed`() {
        assertFalse(Backend.isCleartextBlocked("https://example.com:8000"))
        assertFalse(Backend.isCleartextBlocked("https://192.168.1.20:8000"))
    }

    @Test
    fun `plaintext to a dev loopback host is allowed`() {
        // The debug config exempts exactly these, so the emulator keeps working.
        assertFalse(Backend.isCleartextBlocked("http://10.0.2.2:8000"))
        assertFalse(Backend.isCleartextBlocked("http://localhost:8000"))
        assertFalse(Backend.isCleartextBlocked("http://127.0.0.1:8000"))
    }

    @Test
    fun `plaintext to a real host is blocked`() {
        assertTrue(Backend.isCleartextBlocked("http://192.168.1.20:8000"))
        assertTrue(Backend.isCleartextBlocked("http://example.com"))
        assertTrue(Backend.isCleartextBlocked("http://10.0.2.3:8000"))
    }

    @Test
    fun `a lookalike host does not sneak past`() {
        // Substring matching would wave these through.
        assertTrue(Backend.isCleartextBlocked("http://10.0.2.2.evil.com/x"))
        assertTrue(Backend.isCleartextBlocked("http://localhost.evil.com"))
        assertTrue(Backend.isCleartextBlocked("http://notlocalhost"))
    }

    @Test
    fun `casing and whitespace do not change the verdict`() {
        assertFalse(Backend.isCleartextBlocked("  HTTP://10.0.2.2:8000  "))
        assertTrue(Backend.isCleartextBlocked("HTTP://Example.COM"))
    }

    @Test
    fun `a path or port does not confuse host extraction`() {
        assertFalse(Backend.isCleartextBlocked("http://10.0.2.2:8000/signatures"))
        assertTrue(Backend.isCleartextBlocked("http://example.com:8000/signatures"))
    }
}
