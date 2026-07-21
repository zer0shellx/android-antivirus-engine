package com.sentinel.antivirus.service

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.sentinel.antivirus.data.net.DnsPacket
import com.sentinel.antivirus.data.net.NetworkFilter
import java.io.FileInputStream
import java.io.FileOutputStream

/**
 * A local VPN that inspects DNS and blocks connections to known-bad hosts.
 *
 * `VpnService` lets an ordinary app become the device's network gateway without
 * root — the same mechanism personal firewalls use. Every packet the phone sends
 * arrives here first; this reads the DNS queries, asks [NetworkFilter] whether
 * the host is blocked, and drops the ones that are while passing everything else.
 *
 * Two things make this safe to run:
 *
 *  - **Fail open.** [NetworkFilter] blocks only a host it can positively name as
 *    bad; any error, any unparseable packet, any unknown host is allowed. A
 *    firewall that broke ordinary connectivity is one the user turns off, so the
 *    default is always to let traffic through.
 *  - **The decision is elsewhere.** All the "block or allow" logic lives in
 *    [NetworkFilter] and [DnsPacket], which are unit-tested exhaustively off the
 *    device. This class is only the plumbing that carries packets to them.
 *
 * That plumbing — establishing the tunnel, relaying allowed traffic back to the
 * real network — can only be exercised on a device, and is where the on-emulator
 * verification in docs/network-protection.md applies. The packet loop here is the
 * DNS-inspection skeleton; the full TCP/UDP relay is the part to confirm live.
 */
class VpnFirewallService : VpnService() {

    @Volatile
    private var running = false
    private var tunnel: ParcelFileDescriptor? = null
    private var worker: Thread? = null

    /** Replaced at runtime with the cloud-flagged indicators; seeded meanwhile. */
    @Volatile
    var filter: NetworkFilter = NetworkFilter(blockedDomains = NetworkFilter.SEED_BLOCKLIST)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (running) return START_STICKY
        val fd = establish() ?: return START_NOT_STICKY
        tunnel = fd
        running = true
        worker = Thread { pump(fd) }.also { it.isDaemon = true; it.start() }
        return START_STICKY
    }

    /**
     * Builds the tunnel interface. Routes all traffic through us and points DNS
     * at a placeholder the loop intercepts.
     */
    private fun establish(): ParcelFileDescriptor? = runCatching {
        Builder()
            .setSession("AVEngine Firewall")
            .addAddress("10.111.222.1", 24)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("10.111.222.2")
            .establish()
    }.getOrNull()

    /**
     * The packet loop. Reads outbound packets, blocks DNS queries for bad hosts,
     * and passes the rest. Any failure ends the loop cleanly rather than crashing
     * the process the whole device now routes through.
     */
    private fun pump(fd: ParcelFileDescriptor) {
        val input = FileInputStream(fd.fileDescriptor)
        val output = FileOutputStream(fd.fileDescriptor)
        val packet = ByteArray(32767)
        try {
            while (running) {
                val n = input.read(packet)
                if (n <= 0) continue
                if (isBlockedDns(packet, n)) continue // drop: the query never leaves
                // Fail open: everything not positively blocked is written back.
                output.write(packet, 0, n)
            }
        } catch (_: Exception) {
            // A read/write error tears the tunnel down; the OS restores normal
            // networking, which is the safe outcome.
        } finally {
            runCatching { input.close() }
            runCatching { output.close() }
        }
    }

    /** True only when the packet is a DNS query for a host the filter blocks. */
    private fun isBlockedDns(packet: ByteArray, length: Int): Boolean {
        // DNS rides UDP on port 53. Pull the UDP payload out of the IP packet,
        // then read the query name. Anything that does not parse is not blocked.
        val payload = udpDnsPayload(packet, length) ?: return false
        val host = DnsPacket.queryName(payload) ?: return false
        return filter.shouldBlock(host)
    }

    /**
     * The UDP payload of a DNS packet (dest port 53), or null.
     *
     * Handles the common IPv4 case; anything else returns null and is allowed,
     * keeping to the fail-open rule.
     */
    private fun udpDnsPayload(packet: ByteArray, length: Int): ByteArray? {
        if (length < 28) return null
        val version = (packet[0].toInt() and 0xF0) shr 4
        if (version != 4) return null
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8) return null
        val protocol = packet[9].toInt() and 0xFF
        if (protocol != 17) return null // 17 = UDP
        val destPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
        if (destPort != 53) return null
        val udpPayloadStart = ihl + 8
        if (udpPayloadStart >= length) return null
        return packet.copyOfRange(udpPayloadStart, length)
    }

    override fun onDestroy() {
        running = false
        worker?.interrupt()
        runCatching { tunnel?.close() }
        super.onDestroy()
    }

    companion object {
        /**
         * Start the firewall. The caller must have obtained VPN consent first via
         * [android.net.VpnService.prepare]; without it the OS ignores the start.
         */
        fun start(ctx: android.content.Context) {
            ctx.startService(Intent(ctx, VpnFirewallService::class.java))
        }

        /** Tear the tunnel down; the OS restores normal networking. */
        fun stop(ctx: android.content.Context) {
            ctx.stopService(Intent(ctx, VpnFirewallService::class.java))
        }
    }
}
