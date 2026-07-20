package com.sentinel.antivirus.data.runtime

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Covers spawn analysis: building the process tree and spotting an app running
 * programs the sandbox is meant to stop.
 *
 * The classification is the interesting part, and it is pinned here on real
 * process trees without a device. The descendant walk has to be transitive —
 * `su` spawns a shell spawns the payload — and the classifier has to tell an
 * app's ordinary child processes from the `su`/shell/`pm` calls that betray it.
 */
class ProcessMonitorTest {

    // ---- parsing -----------------------------------------------------------

    @Test
    fun `a pid ppid cmdline record parses`() {
        val p = ProcTree.parseLine("4271|1000|/system/bin/su -c id")!!

        assertEquals(4271, p.pid)
        assertEquals(1000, p.ppid)
        assertEquals("su", p.command) // basename of the first token
    }

    @Test
    fun `the command drops path and arguments`() {
        assertEquals("sh", ProcTree.parseLine("5|4|/system/bin/sh -c 'rm -rf x'")!!.command)
        assertEquals("pm", ProcTree.parseLine("5|4|pm install /data/local/tmp/e.apk")!!.command)
    }

    @Test
    fun `malformed records are skipped`() {
        assertNull(ProcTree.parseLine("garbage"))
        assertNull(ProcTree.parseLine("notanum|1|sh"))
        assertNull(ProcTree.parseLine("5|1")) // no cmdline field
    }

    // ---- the descendant walk -----------------------------------------------

    @Test
    fun `descendants are found transitively`() {
        // app(4271) -> su(4300) -> sh(4301). All three levels belong to the app.
        val procs = listOf(
            ProcessInfo(4271, 1000, "com.evil.app"),
            ProcessInfo(4300, 4271, "su"),
            ProcessInfo(4301, 4300, "sh -c whoami"),
            ProcessInfo(9999, 1, "unrelated") // a different tree
        )

        val kids = ProcTree.descendantsOf(procs, 4271)

        assertEquals(setOf(4300, 4301), kids.map { it.pid }.toSet())
    }

    @Test
    fun `a cycle in the table does not hang the walk`() {
        // A malformed table could point a process at its own descendant.
        val procs = listOf(
            ProcessInfo(10, 20, "a"),
            ProcessInfo(20, 10, "b")
        )

        // Must terminate rather than loop forever.
        ProcTree.descendantsOf(procs, 10)
    }

    // ---- classification ----------------------------------------------------

    @Test
    fun `spawning su is flagged as a root request`() {
        val reason = ProcTree.suspicionOf(ProcessInfo(1, 2, "/system/bin/su"))

        assertTrue(reason!!.contains("root"))
    }

    @Test
    fun `spawning a shell and the package manager are flagged`() {
        assertTrue(ProcTree.suspicionOf(ProcessInfo(1, 2, "sh -c x"))!!.contains("shell"))
        assertTrue(ProcTree.suspicionOf(ProcessInfo(1, 2, "pm install e.apk"))!!.contains("package"))
        assertTrue(ProcTree.suspicionOf(ProcessInfo(1, 2, "mount -o rw /system"))!!.contains("filesystem"))
    }

    @Test
    fun `an app's own child process is not suspicious`() {
        // A sandboxed render or isolated-service child runs the app's own code,
        // not an external binary. It must not be flagged.
        assertNull(ProcTree.suspicionOf(ProcessInfo(1, 2, "com.evil.app:sandboxed_process")))
        assertNull(ProcTree.suspicionOf(ProcessInfo(1, 2, "webview_zygote")))
    }

    // ---- the monitor, through a scripted shell -----------------------------

    private class FakeShell(
        override val rooted: Boolean,
        private val text: Map<String, String> = emptyMap()
    ) : Shell {
        override fun exec(command: String): String? =
            if (!rooted) null
            else text.entries.filter { command.contains(it.key) }.maxByOrNull { it.key.length }?.value
        override fun execBytes(command: String): ByteArray? = exec(command)?.toByteArray()
    }

    @Test
    fun `an app that runs su is caught end to end`() {
        val listing = """
            1000|1|init
            4271|1000|com.evil.app
            4300|4271|/system/bin/su -c sh
            4301|4300|sh -c "cat /data/data/com.bank/f"
        """.trimIndent()
        val shell = FakeShell(
            rooted = true,
            text = mapOf("pidof com.evil.app" to "4271", "for p in /proc" to listing)
        )

        val activity = RuntimeProcessMonitor.monitorPackage("com.evil.app", shell)

        assertTrue(activity.observed)
        assertTrue(activity.requestedRoot)
        assertTrue(activity.spawnedShell)
        assertEquals(2, activity.suspicious.size) // su and the shell under it
    }

    @Test
    fun `an app with only ordinary children is clean`() {
        val listing = """
            4271|1000|com.ok.app
            4290|4271|com.ok.app:sandboxed_process
        """.trimIndent()
        val shell = FakeShell(
            rooted = true,
            text = mapOf("pidof com.ok.app" to "4271", "for p in /proc" to listing)
        )

        val activity = RuntimeProcessMonitor.monitorPid(4271, shell)

        assertTrue(activity.observed)
        assertFalse(activity.hasSuspiciousSpawn)
        assertEquals(1, activity.children.size)
    }

    @Test
    fun `another app's su is not attributed to this one`() {
        // com.evil spawns su; com.ok is a sibling. Monitoring com.ok must not
        // report com.evil's child as its own.
        val listing = """
            4271|1000|com.evil.app
            4300|4271|su
            5555|1000|com.ok.app
        """.trimIndent()
        val shell = FakeShell(
            rooted = true,
            text = mapOf("pidof com.ok.app" to "5555", "for p in /proc" to listing)
        )

        val activity = RuntimeProcessMonitor.monitorPackage("com.ok.app", shell)

        assertFalse("com.evil's su must not attach to com.ok", activity.hasSuspiciousSpawn)
    }

    @Test
    fun `without root nothing is observed`() {
        assertFalse(
            RuntimeProcessMonitor.monitorPackage("com.x", FakeShell(rooted = false)).observed
        )
    }
}
