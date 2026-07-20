package com.sentinel.antivirus.data.runtime

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Covers file-access analysis: parsing open descriptors and spotting an app
 * reading another app's private data.
 *
 * The classification is pinned here on real `fd` listings. The line that matters
 * is cross-app: a file under a package directory that is not the app's own. The
 * negative cases — the app's own data, framework files, libraries, sockets —
 * matter as much, because a classifier that fired on those would fire on every
 * process alive.
 */
class FileAccessMonitorTest {

    // ---- parsing -----------------------------------------------------------

    @Test
    fun `a real path is taken from an fd record`() {
        assertEquals(
            "/data/data/com.bank/databases/accounts.db",
            ProcFd.parseLine("/proc/4271/fd/40|/data/data/com.bank/databases/accounts.db")
        )
    }

    @Test
    fun `sockets and pipes are not files`() {
        assertNull(ProcFd.parseLine("/proc/4271/fd/3|socket:[12345]"))
        assertNull(ProcFd.parseLine("/proc/4271/fd/4|pipe:[999]"))
        assertNull(ProcFd.parseLine("/proc/4271/fd/5|anon_inode:[eventfd]"))
    }

    // ---- ownership ---------------------------------------------------------

    @Test
    fun `the owning package is read from a data path`() {
        assertEquals("com.bank", ProcFd.appDataOwner("/data/data/com.bank/databases/x.db"))
        assertEquals("com.bank", ProcFd.appDataOwner("/data/user/0/com.bank/files/y"))
        assertEquals("com.bank", ProcFd.appDataOwner("/data/user_de/0/com.bank/f"))
        assertNull(ProcFd.appDataOwner("/system/framework/framework.jar"))
    }

    // ---- classification ----------------------------------------------------

    @Test
    fun `reading another app's data is suspicious`() {
        val reason = ProcFd.suspicionOf(
            "/data/data/com.bank/databases/accounts.db", ownPackage = "com.evil.app"
        )

        assertTrue(reason!!.contains("another app"))
        assertTrue(reason.contains("com.bank"))
    }

    @Test
    fun `reading its own data is fine`() {
        assertNull(
            ProcFd.suspicionOf("/data/data/com.evil.app/files/cache", ownPackage = "com.evil.app")
        )
    }

    @Test
    fun `framework files, libraries and devices are fine`() {
        val own = "com.evil.app"
        assertNull(ProcFd.suspicionOf("/system/framework/framework.jar", own))
        assertNull(ProcFd.suspicionOf("/apex/com.android.art/lib64/libart.so", own))
        assertNull(ProcFd.suspicionOf("/dev/null", own))
        assertNull(ProcFd.suspicionOf("/data/app/com.evil.app-1/base.apk", own))
    }

    @Test
    fun `a protected system store is suspicious`() {
        assertTrue(
            ProcFd.suspicionOf("/data/system/users/0/accounts.db", "com.evil.app")!!
                .contains("system")
        )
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
    fun `an app reading another app's database is caught end to end`() {
        val fds = """
            /proc/4271/fd/0|/dev/null
            /proc/4271/fd/12|/data/data/com.evil.app/files/config
            /proc/4271/fd/40|/data/data/com.bank/databases/accounts.db
            /proc/4271/fd/41|/system/framework/framework.jar
            /proc/4271/fd/7|socket:[8899]
        """.trimIndent()
        val shell = FakeShell(
            rooted = true,
            text = mapOf(
                "pidof com.evil.app" to "4271",
                "/proc/4271/cmdline" to "com.evil.app ",
                "/proc/4271/fd" to fds
            )
        )

        val activity = FileAccessMonitor.monitorPackage("com.evil.app", shell)

        assertTrue(activity.observed)
        assertTrue(activity.readsOtherAppData)
        assertEquals(1, activity.suspicious.size)
        assertTrue(activity.suspicious[0].path.contains("com.bank"))
    }

    @Test
    fun `an app touching only its own files is clean`() {
        val fds = """
            /proc/50/fd/12|/data/data/com.ok.app/files/db
            /proc/50/fd/13|/data/data/com.ok.app/cache/x
        """.trimIndent()
        val shell = FakeShell(
            rooted = true,
            text = mapOf("/proc/50/cmdline" to "com.ok.app ", "/proc/50/fd" to fds)
        )

        val activity = FileAccessMonitor.monitorPid(50, shell)

        assertTrue(activity.observed)
        assertFalse(activity.hasSuspiciousAccess)
        assertEquals(2, activity.openFileCount)
    }

    @Test
    fun `a private process suffix does not misread own data as another app's`() {
        // The process is com.ok.app:worker; its own data lives under com.ok.app.
        // The ":worker" suffix must be stripped before the comparison, or the
        // app would appear to be reading "another app" that is itself.
        val fds = "/proc/60/fd/12|/data/data/com.ok.app/files/db"
        val shell = FakeShell(
            rooted = true,
            text = mapOf("/proc/60/cmdline" to "com.ok.app:worker ", "/proc/60/fd" to fds)
        )

        assertFalse(FileAccessMonitor.monitorPid(60, shell).hasSuspiciousAccess)
    }

    @Test
    fun `without root nothing is observed`() {
        assertFalse(
            FileAccessMonitor.monitorPackage("com.x", FakeShell(rooted = false)).observed
        )
    }
}
