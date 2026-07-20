package com.sentinel.antivirus.data

import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Covers the tamper-evidence over the scanner's own databases.
 *
 * This is real HMAC-SHA256 (javax.crypto on the JVM), so the whole thing runs
 * here without a device. The cases that matter are the negative ones: a changed
 * database, a changed key, and a truncated file must all fail the check, because
 * the point of the guard is to notice exactly those.
 */
class IntegrityGuardTest {

    private val key = "a-per-install-secret-key-0123456".toByteArray()
    private val other = "a-different-install-key-98765432".toByteArray()
    private val db = """{"version":42,"signatures":[{"sha256":"abc"}]}"""

    @Test
    fun `an untouched database verifies`() {
        val tag = IntegrityGuard.tag(db, key)

        assertTrue(IntegrityGuard.verify(db, tag, key))
    }

    @Test
    fun `a single changed byte fails`() {
        // The exact attack: malware deletes the hash that names its payload.
        val tag = IntegrityGuard.tag(db, key)
        val edited = db.replace("abc", "abd")

        assertFalse("a modified database must not verify", IntegrityGuard.verify(edited, tag, key))
    }

    @Test
    fun `a removed entry fails`() {
        val tag = IntegrityGuard.tag(db, key)
        val stripped = """{"version":42,"signatures":[]}"""

        assertFalse(IntegrityGuard.verify(stripped, tag, key))
    }

    @Test
    fun `a tag from a different key fails`() {
        // An attacker who rewrites the file but cannot read this install's key
        // cannot forge a matching tag.
        val forged = IntegrityGuard.tag(db, other)

        assertFalse(IntegrityGuard.verify(db, forged, key))
    }

    @Test
    fun `two installs produce different tags for the same data`() {
        assertNotEquals(IntegrityGuard.tag(db, key), IntegrityGuard.tag(db, other))
    }

    @Test
    fun `the tag is stable for the same input`() {
        assertTrue(IntegrityGuard.tag(db, key) == IntegrityGuard.tag(db, key))
    }

    @Test
    fun `a garbage tag does not verify and does not throw`() {
        assertFalse(IntegrityGuard.verify(db, "not-a-real-tag", key))
        assertFalse(IntegrityGuard.verify(db, "", key))
    }

    @Test
    fun `the tag is a sha256-length hex string`() {
        val tag = IntegrityGuard.tag(db, key)

        assertTrue(tag.length == 64)
        assertTrue(tag.all { it in "0123456789abcdef" })
    }
}
