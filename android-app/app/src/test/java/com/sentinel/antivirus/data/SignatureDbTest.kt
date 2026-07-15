package com.sentinel.antivirus.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** Runs against the compiled-in fallback definitions (SampleData.signatureDb). */
class SignatureDbTest {

    private val eicarSha = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    private val eicarMd5 = "44d88612fea8a8f36de82e1278abb02f"

    @Test
    fun `matches EICAR by sha256`() {
        val match = SignatureDb.match(md5 = null, sha256 = eicarSha)
        assertEquals("EICAR-Test-File", match?.name)
        assertEquals("sha256", match?.matchedHashType)
    }

    @Test
    fun `matches EICAR by md5 when sha256 absent`() {
        val match = SignatureDb.match(md5 = eicarMd5, sha256 = null)
        assertEquals("EICAR-Test-File", match?.name)
        assertEquals("md5", match?.matchedHashType)
    }

    @Test
    fun `sha256 takes precedence over md5`() {
        // sha256 matches EICAR, md5 matches nothing -> should still match via sha256.
        val match = SignatureDb.match(md5 = "0".repeat(32), sha256 = eicarSha)
        assertEquals("sha256", match?.matchedHashType)
    }

    @Test
    fun `clean file returns null`() {
        assertNull(SignatureDb.match(md5 = "1".repeat(32), sha256 = "2".repeat(64)))
    }

    @Test
    fun `match is case insensitive`() {
        val match = SignatureDb.match(md5 = null, sha256 = eicarSha.uppercase())
        assertEquals("EICAR-Test-File", match?.name)
    }
}
