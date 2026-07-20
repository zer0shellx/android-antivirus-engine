package com.sentinel.antivirus.data.runtime

import com.sentinel.antivirus.data.deep.IocExtractor

/**
 * What an app is actually doing on the network, right now.
 *
 * [observed] is the honest gate: false means we could not read the socket
 * tables (no root, process gone), and the lists mean nothing — never "the app
 * makes no connections". When true, [connections] are the live sockets that
 * belong to this app, and the derived views pick out the ones that matter: an
 * established connection to a routable, public address is the app talking to the
 * internet at this instant.
 */
data class NetworkActivity(
    val observed: Boolean = false,
    val connections: List<NetworkConnection> = emptyList()
) {
    /** Live, fully-open connections (not listening, not closing). */
    val established: List<NetworkConnection>
        get() = connections.filter { it.state == "ESTABLISHED" }

    /**
     * Established connections to routable public addresses.
     *
     * Loopback and private-range peers are dropped: an app talking to
     * `127.0.0.1` or another app on the LAN is not reaching out to the internet,
     * and only outbound internet traffic is behaviourally interesting here.
     */
    val internetConnections: List<NetworkConnection>
        get() = established.filter { isRoutableRemote(it) }

    /** Distinct remote hosts this app currently holds internet connections to. */
    val remoteHosts: Set<String>
        get() = internetConnections.mapTo(LinkedHashSet()) { it.remoteIp }

    val talkingToInternet: Boolean get() = internetConnections.isNotEmpty()

    /** True if any live internet connection goes to one of [badIps]. */
    fun connectsToAny(badIps: Set<String>): Boolean =
        internetConnections.any { it.remoteIp in badIps }

    private fun isRoutableRemote(c: NetworkConnection): Boolean = when (c.protocol) {
        "tcp" -> IocExtractor.isRoutableIp(c.remoteIp)
        // IPv6: treat anything that is not unspecified or loopback as remote.
        // The address is formatted, not fully canonicalised, so this stays
        // deliberately coarse.
        else -> c.remoteIp != "::" && c.remoteIp != "0:0:0:0:0:0:0:1" && !c.remoteIp.startsWith("fe80")
    }

    companion object {
        val NONE = NetworkActivity()
    }
}

/**
 * Reads the live network connections of a running app through a root [Shell].
 *
 * Dynamic analysis, the behavioural half the brief asks for, without the risk of
 * intercepting traffic: this only *observes* the kernel's socket tables, it never
 * sits in the data path, so it cannot break connectivity the way a VPN layer
 * could. It answers "who is this app connected to" from live state.
 *
 * All logic runs off a [Shell], so the flow — resolve the app's uid, read the
 * tables, attribute and classify — is unit-tested with a scripted shell; only
 * the `su` channel needs the emulator. Off a rooted device it returns
 * [NetworkActivity.NONE].
 */
object RuntimeNetworkMonitor {

    fun monitorPackage(pkg: String, shell: Shell = RootShell): NetworkActivity {
        if (!shell.rooted) return NetworkActivity.NONE
        val pid = RuntimeScanner.pidOf(pkg, shell) ?: return NetworkActivity.NONE
        return monitorPid(pid, shell)
    }

    fun monitorPid(pid: Int, shell: Shell = RootShell): NetworkActivity {
        if (!shell.rooted) return NetworkActivity.NONE

        // The app's uid is the key to attribution: the socket tables are the
        // whole device's, and only rows owned by this uid are this app's.
        val uid = uidOf(pid, shell) ?: return NetworkActivity.NONE

        val tcp = shell.exec("cat /proc/$pid/net/tcp")
        val tcp6 = shell.exec("cat /proc/$pid/net/tcp6")
        if (tcp == null && tcp6 == null) return NetworkActivity.NONE

        val all = ProcNet.parse(tcp ?: "", "tcp") + ProcNet.parse(tcp6 ?: "", "tcp6")
        val mine = all.filter { it.uid == uid }
        return NetworkActivity(observed = true, connections = mine)
    }

    /** Reads the owning uid from `/proc/<pid>/status`. */
    private fun uidOf(pid: Int, shell: Shell): Int? {
        val status = shell.exec("cat /proc/$pid/status") ?: return null
        val line = status.lineSequence().firstOrNull { it.startsWith("Uid:") } ?: return null
        // "Uid:\treal\teffective\tsaved\tfs" -- the real uid is the first number.
        return line.removePrefix("Uid:").trim().split(Regex("\\s+")).firstOrNull()?.toIntOrNull()
    }
}
