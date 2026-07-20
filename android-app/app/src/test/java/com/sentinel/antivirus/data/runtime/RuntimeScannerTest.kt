package com.sentinel.antivirus.data.runtime

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Covers the runtime-scan orchestration with a scripted shell.
 *
 * The real [RootShell] needs a rooted device, but everything it drives — process
 * lookup, reading maps, wiring memory into the scanner — is decided here, on a
 * fake shell that answers `pidof`, `cat /proc/pid/maps` and `dd` from canned
 * data. So the flow from "package name" to "unpacked DEX found in its memory" is
 * proven end to end without a device; only the `su` channel itself is left for
 * on-emulator verification.
 */
class RuntimeScannerTest {

    private val DEX = byteArrayOf(0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0x00)

    /**
     * A shell that answers from scripted rules. Text commands match by
     * substring; the `dd` memory reads resolve against a byte map by address.
     */
    private class FakeShell(
        override val rooted: Boolean,
        private val text: Map<String, String> = emptyMap(),
        private val memory: Map<Long, ByteArray> = emptyMap()
    ) : Shell {
        override fun exec(command: String): String? {
            if (!rooted) return null
            return text.entries.firstOrNull { command.contains(it.key) }?.value
        }

        override fun execBytes(command: String): ByteArray? {
            if (!rooted) return null
            // Parse `... skip=<addr> count=<size> ...` out of the dd command.
            val addr = Regex("skip=(\\d+)").find(command)?.groupValues?.get(1)?.toLongOrNull()
                ?: return null
            val size = Regex("count=(\\d+)").find(command)?.groupValues?.get(1)?.toIntOrNull()
                ?: return null
            val bytes = memory[addr] ?: return null
            return bytes.copyOf(minOf(size, bytes.size))
        }
    }

    @Test
    fun `without root nothing is scanned`() {
        val shell = FakeShell(rooted = false)

        val evidence = RuntimeScanner.scanPackage("com.evil.app", shell)

        assertFalse("no root must read as not-checked", evidence.scanned)
    }

    @Test
    fun `pidof resolves a package to its process`() {
        val shell = FakeShell(rooted = true, text = mapOf("pidof com.evil.app" to "4271\n"))

        assertEquals(4271, RuntimeScanner.pidOf("com.evil.app", shell))
    }

    @Test
    fun `a package not running resolves to no pid`() {
        // pidof returns nothing and the cmdline fallback finds nothing either.
        val shell = FakeShell(rooted = true, text = mapOf("pidof com.evil.app" to "\n"))

        // The fallback command returns null (not scripted) -> no pid.
        assertEquals(null, RuntimeScanner.pidOf("com.evil.app", shell))
    }

    @Test
    fun `an unpacked dex in a live process is found end to end`() {
        // The full path: name -> pid -> maps -> memory -> verdict. The process
        // has a DEX in an anonymous region that no APK on disk contains.
        val maps = """
            7f0000000000-7f0000005000 r-xp 0 fd:00 1  /system/lib64/libart.so
            12c00000-12c10000 rw-p 0 00:00 0  [anon:dalvik-main space]
        """.trimIndent()

        val shell = FakeShell(
            rooted = true,
            text = mapOf(
                "pidof com.evil.app" to "4271",
                "cat /proc/4271/maps" to maps
            ),
            memory = mapOf(0x12c00000L to DEX + ByteArray(64))
        )

        val evidence = RuntimeScanner.scanPackage("com.evil.app", shell)

        assertTrue(evidence.scanned)
        assertEquals(1, evidence.unpackedDex)
        assertTrue(evidence.foundRuntimeCode)
    }

    @Test
    fun `a process with only file-backed code is clean`() {
        val maps = "7f0000000000-7f0000005000 r-xp 0 fd:00 1  /system/lib64/libc.so"
        val shell = FakeShell(
            rooted = true,
            text = mapOf("pidof com.ok.app" to "88", "cat /proc/88/maps" to maps),
            memory = mapOf(0x7f0000000000L to DEX + ByteArray(64)) // even if it looks like dex
        )

        val evidence = RuntimeScanner.scanPid(88, shell)

        assertTrue(evidence.scanned)
        assertEquals("file-backed code is not runtime-injected", 0, evidence.unpackedDex)
    }

    @Test
    fun `empty maps means not scanned`() {
        val shell = FakeShell(rooted = true, text = mapOf("cat /proc/5/maps" to ""))

        assertFalse(RuntimeScanner.scanPid(5, shell).scanned)
    }
}
