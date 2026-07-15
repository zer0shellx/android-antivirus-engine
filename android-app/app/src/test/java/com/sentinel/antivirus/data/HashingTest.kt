package com.sentinel.antivirus.data

import org.junit.Assert.assertEquals
import org.junit.Test

class HashingTest {

    @Test
    fun `hashes known string correctly`() {
        val hashes = Hashing.hash("abc".byteInputStream())
        assertEquals("900150983cd24fb0d6963f7d28e17f72", hashes.md5)
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", hashes.sha256)
    }

    @Test
    fun `hashes empty input correctly`() {
        val hashes = Hashing.hash("".byteInputStream())
        assertEquals("d41d8cd98f00b204e9800998ecf8427e", hashes.md5)
        assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", hashes.sha256)
    }

    @Test
    fun `md5 is 32 hex chars and sha256 is 64`() {
        val hashes = Hashing.hash("sentinel".byteInputStream())
        assertEquals(32, hashes.md5.length)
        assertEquals(64, hashes.sha256.length)
    }
}
