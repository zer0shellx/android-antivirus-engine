package com.sentinel.antivirus.service

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.sentinel.antivirus.MainActivity
import com.sentinel.antivirus.R
import com.sentinel.antivirus.core.Prefs
import com.sentinel.antivirus.data.net.DnsQueryPolicy
import com.sentinel.antivirus.data.net.DnsVpnPacket
import com.sentinel.antivirus.data.net.NetworkBlocklist
import com.sentinel.antivirus.data.Backend
import com.sentinel.antivirus.data.NetworkBlocklistSyncResult
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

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
    private var blocklistWorker: Thread? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (running) return START_STICKY
        NetworkBlocklist.load(this)
        startForeground(NOTIF_ID, notification())
        val fd = establish() ?: run {
            Prefs.init(this)
            Prefs.vpnOn = false
            stopSelf()
            return START_NOT_STICKY
        }
        tunnel = fd
        running = true
        worker = Thread { pump(fd) }.also { it.isDaemon = true; it.start() }
        blocklistWorker = Thread { refreshBlocklist() }.also { it.isDaemon = true; it.start() }
        return START_STICKY
    }

    /**
     * Route only the VPN's virtual DNS address. Ordinary TCP/UDP traffic keeps
     * using Android's network stack, so a DNS proxy failure cannot cut off the
     * device's connectivity.
     */
    private fun establish(): ParcelFileDescriptor? = runCatching {
        Builder()
            .setSession("AVEngine Firewall")
            .addAddress("10.111.222.1", 24)
            .addRoute(DNS_ADDRESS, 32)
            .addDnsServer("10.111.222.2")
            .setMtu(1500)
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
                val query = DnsVpnPacket.parseQuery(packet, n) ?: continue
                when (val result = DnsQueryPolicy.resolve(query.dns, NetworkBlocklist.filter(), ::forward)) {
                    is DnsQueryPolicy.Result.Respond -> {
                        DnsVpnPacket.responsePacket(query, result.dns)?.let(output::write)
                    }
                    DnsQueryPolicy.Result.DisableVpn -> {
                        // A DNS-only VPN that cannot reach an upstream resolver
                        // makes every domain look blocked. End the tunnel so the
                        // OS immediately returns to its normal DNS path.
                        break
                    }
                }
            }
        } catch (_: Exception) {
            // A read/write error tears the tunnel down; the OS restores normal
            // networking, which is the safe outcome.
        } finally {
            runCatching { input.close() }
            runCatching { output.close() }
            // If the packet loop failed by itself, do not leave the UI claiming
            // that a dead tunnel is still protecting the device. A user-initiated
            // stop sets running=false in onDestroy before it reaches this block.
            if (running) {
                running = false
                Prefs.init(this)
                Prefs.vpnOn = false
                stopSelf()
            }
        }
    }

    private fun forward(query: ByteArray): ByteArray? {
        for (server in upstreamDnsServers()) {
            val response = runCatching {
                DatagramSocket().use { socket ->
                    if (!protect(socket)) return@use null
                    socket.soTimeout = DNS_TIMEOUT_MS
                    socket.send(DatagramPacket(query, query.size, server, 53))
                    val buffer = ByteArray(4096)
                    val reply = DatagramPacket(buffer, buffer.size)
                    socket.receive(reply)
                    buffer.copyOf(reply.length)
                }
            }.getOrNull()
            if (response != null) return response
        }
        return null
    }

    /** Prefer resolvers supplied by the active non-VPN network, then public fallbacks. */
    private fun upstreamDnsServers(): List<InetAddress> {
        val systemResolvers = runCatching {
            val connectivity = getSystemService(ConnectivityManager::class.java)
            connectivity.allNetworks.asSequence()
                .filter { network ->
                    val capabilities = connectivity.getNetworkCapabilities(network)
                    capabilities != null &&
                        !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                        capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                }
                .flatMap { network ->
                    connectivity.getLinkProperties(network)?.dnsServers.orEmpty().asSequence()
                }
                .filterNot { it.hostAddress == DNS_ADDRESS }
                .toList()
        }.getOrDefault(emptyList())

        return (systemResolvers + FALLBACK_DNS).distinctBy { it.hostAddress }
    }

    private fun refreshBlocklist() {
        when (val result = Backend.fetchNetworkBlocklist(applicationContext)) {
            is NetworkBlocklistSyncResult.Success ->
                NetworkBlocklist.applyUpdate(applicationContext, result.body)
            is NetworkBlocklistSyncResult.Unreachable,
            is NetworkBlocklistSyncResult.Rejected -> Unit
        }
    }

    override fun onDestroy() {
        running = false
        worker?.interrupt()
        blocklistWorker?.interrupt()
        runCatching { tunnel?.close() }
        super.onDestroy()
    }

    override fun onRevoke() {
        Prefs.init(this)
        Prefs.vpnOn = false
        stopSelf()
        super.onRevoke()
    }

    private fun notification(): android.app.Notification {
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Network firewall", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val pending = PendingIntent.getActivity(
            this, 2, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_nav_shield)
            .setColor(Color.parseColor("#A78BFA"))
            .setContentTitle("Network firewall active")
            .setContentText("Known malware domains are blocked on this device")
            .setOngoing(true)
            .setShowWhen(false)
            .setContentIntent(pending)
            .build()
    }

    companion object {
        private const val CHANNEL_ID = "sentinel_firewall"
        private const val NOTIF_ID = 1003
        private const val DNS_ADDRESS = "10.111.222.2"
        private const val DNS_TIMEOUT_MS = 1500
        private val FALLBACK_DNS = listOf(
            InetAddress.getByAddress(byteArrayOf(1, 1, 1, 1)),
            InetAddress.getByAddress(byteArrayOf(8, 8, 8, 8))
        )

        /**
         * Start the firewall. The caller must have obtained VPN consent first via
         * [android.net.VpnService.prepare]; without it the OS ignores the start.
         */
        fun start(ctx: Context) {
            ContextCompat.startForegroundService(ctx, Intent(ctx, VpnFirewallService::class.java))
        }

        /** Tear the tunnel down; the OS restores normal networking. */
        fun stop(ctx: Context) {
            ctx.stopService(Intent(ctx, VpnFirewallService::class.java))
        }
    }
}
