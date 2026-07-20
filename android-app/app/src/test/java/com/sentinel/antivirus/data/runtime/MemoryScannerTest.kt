package com.sentinel.antivirus.data.runtime

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Covers the memory-analysis detection core on fabricated memory.
 *
 * The root-only business of reading another process's RAM is behind the
 * [MemoryReader] interface, so everything that *decides* what is suspicious runs
 * here without a device. A fake reader hands the scanner exactly the bytes a
 * real process would have at each address, including a DEX image hidden in a
 * region no file backs — the case that justifies the whole feature.
 */
class MemoryScannerTest {

    private val DEX = byteArrayOf(0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0x00) // "dex\n035\0"
    private val ELF = byteArrayOf(0x7F, 0x45, 0x4C, 0x46, 0x02, 0x01, 0x01, 0x00)

    /** A reader backed by a map of address -> bytes at that address. */
    private class FakeMemory(private val contents: Map<Long, ByteArray>) : MemoryReader {
        override fun read(address: Long, size: Int): ByteArray? {
            val bytes = contents[address] ?: return null
            return bytes.copyOf(minOf(size, bytes.size))
        }
    }

    private fun region(
        start: Long, size: Long, perms: String = "r--p", path: String = ""
    ) = MemoryRegion(
        start = start, end = start + size,
        read = perms[0] == 'r', write = perms[1] == 'w', execute = perms[2] == 'x',
        path = path
    )

    // ---- the headline case -------------------------------------------------

    @Test
    fun `a dex image in anonymous memory is unpacked code`() {
        // The whole reason memory analysis exists: code that runs but was never
        // in the APK. Here it sits in a region with no file behind it.
        val regions = listOf(
            region(0x10000, 4096, "r-xp", "/system/lib64/libc.so"), // real lib
            region(0x20000, 8192, "rw-p", "[anon:dalvik-heap]")     // hidden dex
        )
        val memory = FakeMemory(mapOf(0x20000L to DEX + ByteArray(64)))

        val evidence = MemoryScanner.scan(regions, memory)

        assertTrue(evidence.scanned)
        assertEquals(1, evidence.unpackedDex)
        assertTrue(evidence.foundRuntimeCode)
        assertTrue(evidence.findings.any { it.kind == "unpacked-dex" })
    }

    @Test
    fun `injected native code in anonymous memory is found`() {
        val regions = listOf(region(0x30000, 4096, "r-xp", ""))
        val memory = FakeMemory(mapOf(0x30000L to ELF + ByteArray(64)))

        val evidence = MemoryScanner.scan(regions, memory)

        assertEquals(1, evidence.injectedElf)
        assertTrue(evidence.foundRuntimeCode)
    }

    // ---- what must NOT be flagged ------------------------------------------

    @Test
    fun `a dex backed by a real file on disk is not runtime code`() {
        // classes.dex mapped from the APK is exactly what static analysis
        // already reads. Flagging it would fire on every app that runs.
        val regions = listOf(region(0x40000, 8192, "r--p", "/data/app/com.x/base.apk"))
        val memory = FakeMemory(mapOf(0x40000L to DEX + ByteArray(64)))

        val evidence = MemoryScanner.scan(regions, memory)

        assertEquals(0, evidence.unpackedDex)
        assertFalse(evidence.foundRuntimeCode)
    }

    @Test
    fun `ordinary anonymous data is not code`() {
        val regions = listOf(region(0x50000, 4096, "rw-p", "[anon:libc_malloc]"))
        val memory = FakeMemory(mapOf(0x50000L to ByteArray(64) { 0x41 })) // "AAAA..."

        val evidence = MemoryScanner.scan(regions, memory)

        assertEquals(0, evidence.unpackedDex)
        assertEquals(0, evidence.injectedElf)
        assertTrue(evidence.scanned)
    }

    @Test
    fun `a region that cannot be read is skipped, not counted`() {
        // The map lists it but the read fails -- unmapped between listing and
        // reading, or a guard page. That is "skip", never "empty and clean".
        val regions = listOf(region(0x60000, 4096, "r-xp", ""))
        val memory = FakeMemory(emptyMap()) // every read returns null

        val evidence = MemoryScanner.scan(regions, memory)

        assertEquals(0, evidence.unpackedDex)
        assertTrue(evidence.scanned) // the scan ran; it just found nothing
    }

    @Test
    fun `no regions means not scanned`() {
        val evidence = MemoryScanner.scan(emptyList(), FakeMemory(emptyMap()))

        assertFalse("no regions must read as not-checked", evidence.scanned)
    }

    // ---- writable-and-executable pages -------------------------------------

    @Test
    fun `a writable executable anonymous page is reported`() {
        val regions = listOf(region(0x70000, 4096, "rwxp", "[anon]"))
        val memory = FakeMemory(mapOf(0x70000L to ByteArray(64)))

        val evidence = MemoryScanner.scan(regions, memory)

        assertEquals(1, evidence.writableExecutable)
        assertTrue(evidence.findings.any { it.kind == "w+x-region" })
    }

    @Test
    fun `a normal read-execute library is not a w-x finding`() {
        val regions = listOf(region(0x80000, 4096, "r-xp", "/system/lib/libfoo.so"))
        val memory = FakeMemory(mapOf(0x80000L to ByteArray(64)))

        assertEquals(0, MemoryScanner.scan(regions, memory).writableExecutable)
    }

    // ---- indicators recovered from unpacked code ---------------------------

    @Test
    fun `indicators are recovered from an unpacked dex in memory`() {
        // The payoff: the C2 URL the packed APK hid is now readable, because the
        // unpacked DEX in memory carries its string table in the clear.
        // Padded past the scanner's minimum-payload floor: a real unpacked DEX
        // is kilobytes, and a 150-byte fixture would be dismissed as a stub.
        val dex = buildDexWithString("http://c2.hidden-host.com/gate") + ByteArray(2048)
        val regions = listOf(region(0x90000, dex.size.toLong(), "rw-p", "[anon:dalvik]"))
        val memory = FakeMemory(mapOf(0x90000L to dex))

        val evidence = MemoryScanner.scan(regions, memory)

        assertEquals(1, evidence.unpackedDex)
        assertTrue(
            "C2 domain not recovered from memory: ${evidence.ioc.domains}",
            evidence.ioc.domains.any { it.contains("hidden-host.com") }
        )
    }

    /** A minimal valid DEX whose string table contains [s]. */
    private fun buildDexWithString(s: String): ByteArray {
        val strings = listOf(s)
        val idTableOff = 112
        val dataOff = idTableOff + strings.size * 4
        val data = mutableListOf<Byte>()
        val offsets = mutableListOf<Int>()
        strings.forEach { str ->
            offsets.add(dataOff + data.size)
            data.add(str.length.toByte())
            data.addAll(str.toByteArray(Charsets.UTF_8).toList())
            data.add(0)
        }
        val out = ByteArray(dataOff + data.size)
        byteArrayOf(0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0x00).copyInto(out)
        writeU4(out, 56, strings.size)
        writeU4(out, 60, idTableOff)
        offsets.forEachIndexed { i, off -> writeU4(out, idTableOff + i * 4, off) }
        data.forEachIndexed { i, b -> out[dataOff + i] = b }
        return out
    }

    private fun writeU4(b: ByteArray, off: Int, v: Int) {
        b[off] = (v and 0xFF).toByte(); b[off + 1] = ((v shr 8) and 0xFF).toByte()
        b[off + 2] = ((v shr 16) and 0xFF).toByte(); b[off + 3] = ((v shr 24) and 0xFF).toByte()
    }
}
