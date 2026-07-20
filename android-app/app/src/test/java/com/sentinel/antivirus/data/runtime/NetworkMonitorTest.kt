package com.sentinel.antivirus.data.runtime

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Covers live network monitoring: parsing the kernel socket tables and
 * attributing connections to the right app.
 *
 * The parser reads `/proc/<pid>/net/tcp`, whose addresses are stored in the
 * kernel's in-memory byte order — the classic trap where `0100007F` is
 * `127.0.0.1`, not `1.0.0.127`. Getting that wrong would mislabel every remote,
 * so the byte order is pinned here against known values. The attribution — one
 * app's connections out of the whole device's table — is pinned too, since the
 * socket table is shared and only the uid ties a row to an app.
 */
class NetworkMonitorTest {

    // ---- address decoding --------------------------------------------------

    @Test
    fun `an ipv4 address is decoded from little-endian hex`() {
        // 0100007F -> 127.0.0.1, and port 1F90 -> 8080.
        val line = "1: 0100007F:1F90 5DB8D8AD:01BB 01 0:0 0:0 0 10123 0 99999"

        val c = ProcNet.parseLine(line, "tcp")!!

        assertEquals("173.216.184.93", c.remoteIp) // AD D8 B8 5D reversed
        assertEquals(443, c.remotePort)            // 01BB
        assertEquals("ESTABLISHED", c.state)
        assertEquals(10123, c.uid)
    }

    @Test
    fun `loopback is recognised`() {
        val line = "0: 0100007F:0035 0100007F:C1B6 01 0:0 0:0 0 0 0 1"

        val c = ProcNet.parseLine(line, "tcp")!!

        assertEquals("127.0.0.1", c.remoteIp)
    }

    @Test
    fun `listening sockets are parsed with their state`() {
        val line = "2: 00000000:1F40 00000000:0000 0A 0:0 0:0 0 0 0 55555"

        val c = ProcNet.parseLine(line, "tcp")!!

        assertEquals("LISTEN", c.state)
        assertEquals("0.0.0.0", c.remoteIp)
    }

    @Test
    fun `malformed rows are skipped`() {
        assertNull(ProcNet.parseLine("garbage", "tcp"))
        assertNull(ProcNet.parseLine("1: 0100007F 5DB8D8AD:01BB 01", "tcp")) // local missing port
        assertNull(ProcNet.parseLine("1: 0100007F:1F90 5DB8D8AD:01BB 01 0:0", "tcp")) // too few cols
    }

    @Test
    fun `the header row is ignored by the table parser`() {
        val table = """
            sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
               0: 0100007F:0035 5DB8D8AD:01BB 01 00000000:00000000 00:00000000 00000000  10200  0 123
        """.trimIndent()

        val conns = ProcNet.parse(table, "tcp")

        assertEquals(1, conns.size)
        assertEquals(10200, conns[0].uid)
    }

    // ---- classification ----------------------------------------------------

    @Test
    fun `an established connection to a public address is internet traffic`() {
        val activity = NetworkActivity(
            observed = true,
            connections = listOf(
                NetworkConnection("tcp", "93.184.216.34", 443, "ESTABLISHED", 10123)
            )
        )

        assertTrue(activity.talkingToInternet)
        assertEquals(setOf("93.184.216.34"), activity.remoteHosts)
    }

    @Test
    fun `loopback and private peers are not internet traffic`() {
        val activity = NetworkActivity(
            observed = true,
            connections = listOf(
                NetworkConnection("tcp", "127.0.0.1", 8080, "ESTABLISHED", 10123),
                NetworkConnection("tcp", "192.168.1.10", 445, "ESTABLISHED", 10123),
                NetworkConnection("tcp", "10.0.0.5", 22, "ESTABLISHED", 10123)
            )
        )

        assertFalse("private/loopback peers are not the internet", activity.talkingToInternet)
    }

    @Test
    fun `a listening socket is not an outbound connection`() {
        val activity = NetworkActivity(
            observed = true,
            connections = listOf(
                NetworkConnection("tcp", "93.184.216.34", 443, "LISTEN", 10123)
            )
        )

        assertFalse(activity.talkingToInternet)
    }

    @Test
    fun `a connection to a known-bad address is caught`() {
        val activity = NetworkActivity(
            observed = true,
            connections = listOf(
                NetworkConnection("tcp", "45.148.10.99", 8443, "ESTABLISHED", 10123)
            )
        )

        assertTrue(activity.connectsToAny(setOf("45.148.10.99")))
        assertFalse(activity.connectsToAny(setOf("1.1.1.1")))
    }

    // ---- attribution through a scripted shell ------------------------------

    private class FakeShell(
        override val rooted: Boolean,
        private val text: Map<String, String> = emptyMap()
    ) : Shell {
        override fun exec(command: String): String? {
            if (!rooted) return null
            // Most-specific match wins, so "/net/tcp6" is not shadowed by the
            // "/net/tcp" key that is a substring of it.
            return text.entries.filter { command.contains(it.key) }
                .maxByOrNull { it.key.length }?.value
        }
        override fun execBytes(command: String): ByteArray? = exec(command)?.toByteArray()
    }

    @Test
    fun `only the target app's connections are attributed to it`() {
        // The shared table holds two apps' sockets. The target app is uid 10123;
        // the other row (uid 10500) belongs to a different app and must not be
        // reported as this one's traffic.
        val table = """
            sl local rem st tx rx tr when retr uid to inode
            0: 0100007F:1F90 22D8B85D:01BB 01 0:0 0:0 0 10123 0 1
            1: 0100007F:1F91 33D8B85D:01BB 01 0:0 0:0 0 10500 0 2
        """.trimIndent()
        val shell = FakeShell(
            rooted = true,
            text = mapOf(
                "pidof com.target" to "4271",
                "/proc/4271/status" to "Name:\tcom.target\nUid:\t10123\t10123\t10123\t10123",
                "/proc/4271/net/tcp" to table,
                "/proc/4271/net/tcp6" to "" // no IPv6 sockets
            )
        )

        val activity = RuntimeNetworkMonitor.monitorPackage("com.target", shell)

        assertTrue(activity.observed)
        assertEquals("only the target app's socket is attributed", 1, activity.connections.size)
        assertEquals(10123, activity.connections[0].uid)
    }

    @Test
    fun `without root nothing is observed`() {
        val activity = RuntimeNetworkMonitor.monitorPackage("com.x", FakeShell(rooted = false))

        assertFalse(activity.observed)
    }

    @Test
    fun `an app with no readable uid is not observed`() {
        val shell = FakeShell(
            rooted = true,
            text = mapOf("pidof com.x" to "5", "/proc/5/net/tcp" to "sl local rem\n")
            // no /proc/5/status -> uid cannot be read
        )

        assertFalse(RuntimeNetworkMonitor.monitorPackage("com.x", shell).observed)
    }
}
