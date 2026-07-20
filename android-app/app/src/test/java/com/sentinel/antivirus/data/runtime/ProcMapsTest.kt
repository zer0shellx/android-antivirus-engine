package com.sentinel.antivirus.data.runtime

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Covers parsing of `/proc/<pid>/maps` against real-shaped lines.
 *
 * The parser reads text from a rooted device, which is attacker-adjacent — a
 * malicious app controls its own mappings and their names. A malformed or
 * hostile line must be skipped, never crash the scan, and the region flags have
 * to be exact because everything downstream keys off anonymous-versus-file and
 * the permission bits.
 */
class ProcMapsTest {

    @Test
    fun `a file-backed executable region is parsed`() {
        val line = "7f8a2c00000-7f8a2c05000 r-xp 00000000 fd:00 1234  /system/lib64/libc.so"

        val region = ProcMaps.parseLine(line)!!

        assertEquals(0x7f8a2c00000L, region.start)
        assertEquals(0x7f8a2c05000L, region.end)
        assertTrue(region.read)
        assertFalse(region.write)
        assertTrue(region.execute)
        assertEquals("/system/lib64/libc.so", region.path)
        assertTrue(region.fileBacked)
        assertFalse(region.anonymous)
    }

    @Test
    fun `an anonymous region has no backing file`() {
        val line = "12c00000-12e00000 rw-p 00000000 00:00 0          [anon:dalvik-main space]"

        val region = ProcMaps.parseLine(line)!!

        assertTrue(region.anonymous)
        assertFalse(region.fileBacked)
        assertTrue(region.write)
        assertFalse(region.execute)
    }

    @Test
    fun `a truly pathless region is anonymous`() {
        val line = "b0000000-b0001000 rw-p 00000000 00:00 0"

        val region = ProcMaps.parseLine(line)!!

        assertTrue(region.anonymous)
        assertEquals("", region.path)
    }

    @Test
    fun `heap and stack count as anonymous`() {
        assertTrue(ProcMaps.parseLine("aaaa-bbbb rw-p 0 00:00 0 [heap]")!!.anonymous)
        assertTrue(ProcMaps.parseLine("aaaa-bbbb rw-p 0 00:00 0 [stack]")!!.anonymous)
    }

    @Test
    fun `a writable executable region is flagged`() {
        val region = ProcMaps.parseLine("10000-11000 rwxp 0 00:00 0 [anon:jit-cache]")!!

        assertTrue(region.writableExecutable)
    }

    // ---- hostile and malformed input ---------------------------------------

    @Test
    fun `malformed lines are skipped, not fatal`() {
        assertNull(ProcMaps.parseLine(""))
        assertNull(ProcMaps.parseLine("garbage"))
        assertNull(ProcMaps.parseLine("nothex-nothex rw-p 0 00:00 0"))
        assertNull(ProcMaps.parseLine("10000 rw-p")) // no range dash
        assertNull(ProcMaps.parseLine("20000-10000 rw-p 0 00:00 0")) // end before start
    }

    @Test
    fun `a path containing spaces survives`() {
        val line = "10000-11000 r--p 0 fd:00 1  /data/app/My App With Spaces/base.apk"

        val region = ProcMaps.parseLine(line)!!

        assertEquals("/data/app/My App With Spaces/base.apk", region.path)
    }

    @Test
    fun `a full maps dump parses to the right region count`() {
        val dump = """
            12c00000-12e00000 rw-p 00000000 00:00 0    [anon:dalvik-main space]
            7f8a2c00000-7f8a2c05000 r-xp 00000000 fd:00 1234  /system/lib64/libc.so

            b0000000-b0001000 ---p 00000000 00:00 0
            invalid line here
            c0000000-c0002000 rwxp 00000000 00:00 0    [anon:jit]
        """.trimIndent()

        val regions = ProcMaps.parse(dump)

        // Four well-formed lines; the blank and the invalid one are dropped.
        assertEquals(4, regions.size)
        assertEquals(1, regions.count { it.writableExecutable })
    }
}
