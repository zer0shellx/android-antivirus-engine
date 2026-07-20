package com.sentinel.antivirus.data.runtime

/**
 * One socket a process currently holds, read from `/proc/<pid>/net/tcp`.
 *
 * This is behaviour, not capability. The manifest says an app *can* use the
 * network; this says it *is* connected, right now, to a specific address. A
 * banking trojan beaconing to its command server, a piece of spyware streaming
 * to a collection endpoint — the connection is live in this table while it
 * happens, and reading it is how dynamic analysis catches what a static permission
 * list only hints at.
 */
data class NetworkConnection(
    val protocol: String,        // "tcp" or "tcp6"
    val remoteIp: String,
    val remotePort: Int,
    val state: String,
    /**
     * The Linux uid that owns the socket.
     *
     * This is what makes per-app attribution possible. On stock Android every
     * app shares one network namespace, so `/proc/<pid>/net/tcp` lists the whole
     * device's sockets; the uid column is the only thing tying a connection to
     * the app that opened it. The monitor filters by the target app's uid.
     */
    val uid: Int
) {
    val endpoint: String get() = "$remoteIp:$remotePort"
}

/**
 * Parses the kernel's socket tables at `/proc/<pid>/net/tcp` and `.../tcp6`.
 *
 * Separated from the reading so it can be tested against real table text without
 * a device. Addresses are stored the way the kernel holds them in memory — an
 * IPv4 address is the little-endian hex of the 32-bit value, so `0100007F` is
 * `127.0.0.1` — and a malformed row is skipped, never fatal.
 *
 * ```
 * sl  local_address rem_address   st tx_queue rx_queue tr tm->when ...
 *  1: 0100007F:1F90 0A69A8C0:01BB 01 00000000:00000000 ...
 * ```
 */
object ProcNet {

    /** TCP states, by the hex code in the `st` column. */
    private val STATES = mapOf(
        "01" to "ESTABLISHED", "02" to "SYN_SENT", "03" to "SYN_RECV",
        "04" to "FIN_WAIT1", "05" to "FIN_WAIT2", "06" to "TIME_WAIT",
        "07" to "CLOSE", "08" to "CLOSE_WAIT", "09" to "LAST_ACK",
        "0A" to "LISTEN", "0B" to "CLOSING"
    )

    private const val MAX_LINES = 20_000

    fun parse(text: String, protocol: String): List<NetworkConnection> {
        val out = ArrayList<NetworkConnection>()
        var count = 0
        for (raw in text.lineSequence()) {
            if (count++ >= MAX_LINES) break
            val line = raw.trim()
            // Skip the header row and anything without a leading "N:" index.
            if (line.isEmpty() || !line.substringBefore(':', "").trim().all { it.isDigit() }) continue
            if (line.substringBefore(':', "").isBlank()) continue
            parseLine(line, protocol)?.let(out::add)
        }
        return out
    }

    fun parseLine(line: String, protocol: String): NetworkConnection? {
        val cols = line.trim().split(Regex("\\s+"))
        // Columns: sl(0) local(1) rem(2) st(3) tx:rx(4) tr:when(5) retrnsmt(6)
        // uid(7) timeout(8) inode(9) ... — need through the uid.
        if (cols.size < 8) return null

        val remote = cols[2].split(':')
        if (remote.size != 2) return null
        val ip = hexToIp(remote[0]) ?: return null
        val port = remote[1].toIntOrNull(16) ?: return null
        val state = STATES[cols[3].uppercase()] ?: cols[3]
        val uid = cols[7].toIntOrNull() ?: return null

        return NetworkConnection(protocol, ip, port, state, uid)
    }

    /**
     * Formats a hex address from the table as a readable IP.
     *
     * IPv4 is eight hex digits, little-endian, so the octets come out reversed.
     * IPv6 is thirty-two, in network order but word-swapped the way the kernel
     * writes them; it is formatted compactly rather than fully canonicalised —
     * enough to recognise loopback and to show an analyst where traffic went.
     */
    private fun hexToIp(hex: String): String? = when (hex.length) {
        8 -> {
            val b = (0..3).map { hex.substring(it * 2, it * 2 + 2).toIntOrNull(16) ?: return null }
            "${b[3]}.${b[2]}.${b[1]}.${b[0]}"
        }
        32 -> {
            // Sixteen bytes; group into eight 16-bit words, drop leading zeros.
            val words = (0..7).map {
                val hi = hex.substring(it * 4, it * 4 + 2).toIntOrNull(16) ?: return null
                val lo = hex.substring(it * 4 + 2, it * 4 + 4).toIntOrNull(16) ?: return null
                (hi shl 8) or lo
            }
            if (words.all { it == 0 }) "::" else words.joinToString(":") { it.toString(16) }
        }
        else -> null
    }
}
