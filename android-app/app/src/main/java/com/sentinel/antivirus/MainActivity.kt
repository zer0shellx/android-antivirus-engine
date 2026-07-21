package com.sentinel.antivirus

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.PorterDuff
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.Gravity
import android.view.View
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import android.widget.Toast
import com.sentinel.antivirus.core.Prefs
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.data.ApkScanState
import com.sentinel.antivirus.data.ApkScanner
import com.sentinel.antivirus.data.AppCatalog
import com.sentinel.antivirus.data.Backend
import com.sentinel.antivirus.data.DeviceScanner
import com.sentinel.antivirus.data.ProtectionLog
import com.sentinel.antivirus.data.Quarantine
import com.sentinel.antivirus.data.RiskEngine
import com.sentinel.antivirus.data.SignatureDb
import com.sentinel.antivirus.data.StorageScanState
import com.sentinel.antivirus.data.StorageScanner
import com.sentinel.antivirus.data.SyncResult
import com.sentinel.antivirus.service.FloatingShieldService
import com.sentinel.antivirus.service.ProtectionService
import com.sentinel.antivirus.service.VpnFirewallService
import com.sentinel.antivirus.service.SignatureSyncJob
import com.sentinel.antivirus.service.ThreatNotifier
import com.sentinel.antivirus.ui.Nav
import com.sentinel.antivirus.ui.Screen
import com.sentinel.antivirus.ui.screens.buildScreen

class MainActivity : AppCompatActivity(), Nav {

    private lateinit var ui: Ui
    private lateinit var host: FrameLayout
    private lateinit var navBar: LinearLayout
    private val stack = ArrayDeque<Screen>()

    private var pendingShield = false

    private val notifPermLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { /* status reflected by system */ }

    private val apkPickLauncher =
        registerForActivityResult(ActivityResultContracts.GetContent()) { uri ->
            if (uri != null) scanPickedFile(uri)
        }

    private val folderPickLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
            if (uri != null) scanFolder(uri)
        }

    // The system VPN consent dialog. Approving it lets the firewall become the
    // device's network gateway; only then may the service start.
    private val vpnConsentLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
            if (res.resultCode == RESULT_OK) {
                Prefs.vpnOn = true
                VpnFirewallService.start(this)
                render()
            } else {
                Prefs.vpnOn = false
                Toast.makeText(this, "VPN permission denied — firewall not started", Toast.LENGTH_SHORT).show()
                render()
            }
        }

    private data class NavTab(val root: View, val icon: ImageView, val label: TextView)
    private val tabs = mutableListOf<NavTab>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Prefs.init(this)
        Quarantine.init(this)
        ProtectionLog.init(this)
        RiskEngine.threshold = Prefs.riskThreshold
        AppCatalog.load(this)
        ui = Ui(this)

        // The signature bundle is ~3 MB of JSON; parsing it on the main thread
        // would stall the first frame. Screens render against the fallback until
        // it lands, and scans call load() themselves before matching.
        loadSignaturesAsync()

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(ui.BG)
        }

        host = FrameLayout(this)
        root.addView(host, LinearLayout.LayoutParams(ui.MP, 0, 1f))

        val divider = View(this).apply { setBackgroundColor(ui.BORDER) }
        root.addView(divider, LinearLayout.LayoutParams(ui.MP, ui.dp(1)))

        navBar = buildNavBar()
        root.addView(navBar, LinearLayout.LayoutParams(ui.MP, ui.dp(66)))

        setContentView(root)

        ViewCompat.setOnApplyWindowInsetsListener(root) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            v.setPadding(0, bars.top, 0, bars.bottom)
            insets
        }

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (stack.size > 1) back() else finish()
            }
        })

        // Keep definitions fresh without the user having to remember. Idempotent:
        // re-registering the same job id replaces rather than duplicates it.
        SignatureSyncJob.schedule(this)

        // Resume any services that were left enabled.
        if (Prefs.protectionOn) {
            ProtectionService.start(this)
            ensureNotificationPermission()
        }
        if (Prefs.shieldOn && canDrawOverlays()) FloatingShieldService.start(this)
        // Resume the firewall only if VPN consent is still granted; never prompt
        // for it on a cold start.
        if (Prefs.vpnOn && VpnService.prepare(this) == null) VpnFirewallService.start(this)

        stack.addLast(Screen.Dashboard)
        render()
    }

    override fun onResume() {
        super.onResume()
        // The overlay permission is granted on a separate settings screen.
        if (pendingShield) {
            pendingShield = false
            if (canDrawOverlays()) {
                enableShield()
            } else {
                Prefs.shieldOn = false
                Toast.makeText(this, "Display-over-apps permission denied", Toast.LENGTH_SHORT).show()
                render()
            }
        }
        // Re-read installed apps whenever we come back to the foreground, so a
        // permission the user revoked in system Settings (or an app they just
        // installed/removed) is reflected instead of the list cached at startup.
        if (AppCatalog.loadedFromDevice) {
            Thread {
                AppCatalog.load(this)
                runOnUiThread { if (!isFinishing && !isDestroyed) render() }
            }.start()
        }
    }

    // ---- Nav: navigation -------------------------------------------------
    override fun go(screen: Screen) { stack.addLast(screen); render() }

    override fun reset(screen: Screen) { stack.clear(); stack.addLast(screen); render() }

    override fun replaceTop(screen: Screen) {
        if (stack.isNotEmpty()) stack.removeLast()
        stack.addLast(screen)
        render()
    }

    override fun back() {
        if (stack.size > 1) { stack.removeLast(); render() }
    }

    // ---- Nav: app actions ------------------------------------------------
    override fun isProtectionOn(): Boolean = Prefs.protectionOn
    override fun isShieldOn(): Boolean = Prefs.shieldOn
    override fun hasPasscode(): Boolean = Prefs.hasPasscode()

    override fun requestSetProtection(on: Boolean) {
        if (on) {
            applyProtection(true)
            ensureNotificationPermission()
        } else {
            // Gate turning protection off behind the passcode.
            go(Screen.Lock("disable"))
        }
    }

    override fun applyProtection(on: Boolean) {
        Prefs.protectionOn = on
        if (on) ProtectionService.start(this) else ProtectionService.stop(this)
        render()
    }

    override fun requestSetShield(on: Boolean) {
        if (on) {
            if (canDrawOverlays()) {
                enableShield()
            } else {
                pendingShield = true
                requestOverlayPermission()
            }
        } else {
            Prefs.shieldOn = false
            FloatingShieldService.stop(this)
            render()
        }
    }

    private fun enableShield() {
        Prefs.shieldOn = true
        FloatingShieldService.start(this)
        render()
    }

    override fun isVpnOn(): Boolean = Prefs.vpnOn

    override fun requestSetVpn(on: Boolean) {
        if (on) {
            // prepare() returns a consent Intent the first time, or null once the
            // user has already approved this app as a VPN.
            val consent = VpnService.prepare(this)
            if (consent != null) {
                try {
                    vpnConsentLauncher.launch(consent)
                } catch (_: Exception) {
                    Prefs.vpnOn = false
                    Toast.makeText(this, "This device has no VPN support", Toast.LENGTH_SHORT).show()
                    render()
                }
            } else {
                Prefs.vpnOn = true
                VpnFirewallService.start(this)
                render()
            }
        } else {
            Prefs.vpnOn = false
            VpnFirewallService.stop(this)
            render()
        }
    }

    // ---- APK scanning ------------------------------------------------------
    override fun pickApkForScan() {
        apkPickLauncher.launch("*/*")
    }

    private fun scanPickedFile(uri: android.net.Uri) {
        Thread {
            // No-op once the startup load has finished; blocks until ready if
            // the user reached a scan before it did.
            SignatureDb.load(this)
            val result = try {
                ApkScanner.scan(this, uri)
            } catch (e: Exception) {
                null
            }
            result?.match?.let { match ->
                Backend.reportDetection(result.sha256, result.md5, result.fileName, match)
            }
            runOnUiThread {
                if (result == null) {
                    Toast.makeText(this, "Could not read the selected file", Toast.LENGTH_SHORT).show()
                    return@runOnUiThread
                }
                ApkScanState.result = result
                if (stack.lastOrNull() is Screen.Apk) render() else go(Screen.Apk)
            }
        }.start()
    }

    // ---- remediation -------------------------------------------------------
    override fun uninstallApp(pkg: String) {
        val intent = Intent(Intent.ACTION_DELETE, Uri.parse("package:$pkg"))
        try {
            startActivity(intent)
        } catch (_: Exception) {
            Toast.makeText(this, "Could not open uninstaller", Toast.LENGTH_SHORT).show()
        }
    }

    override fun ignoreApp(appId: String) {
        val nowIgnored = !Prefs.isIgnored(appId)
        Prefs.setIgnored(appId, nowIgnored)
        Toast.makeText(this, if (nowIgnored) "App ignored" else "App restored", Toast.LENGTH_SHORT).show()
        render()
    }

    override fun quarantineScannedFile() {
        val result = ApkScanState.result ?: return
        val match = result.match ?: return
        Toast.makeText(this, "Quarantining…", Toast.LENGTH_SHORT).show()
        Thread {
            val record = Quarantine.quarantine(result.uri, result, match, System.currentTimeMillis())
            if (record != null) {
                Backend.reportDetection(result.sha256, result.md5, result.fileName, match, verdict = "quarantined")
            }
            runOnUiThread {
                when {
                    record == null ->
                        Toast.makeText(this, "Quarantine failed", Toast.LENGTH_SHORT).show()
                    record.originalRemoved -> {
                        Toast.makeText(this, "Encrypted and moved to quarantine", Toast.LENGTH_SHORT).show()
                        go(Screen.Quarantine)
                    }
                    // The platform gives no delete permission for a picked file,
                    // so say the original is still there rather than imply it is
                    // gone.
                    else -> {
                        Toast.makeText(
                            this,
                            "Encrypted copy vaulted — original file still on device",
                            Toast.LENGTH_LONG
                        ).show()
                        go(Screen.Quarantine)
                    }
                }
            }
        }.start()
    }

    override fun deleteQuarantined(id: String) {
        Quarantine.delete(id)
        Toast.makeText(this, "Removed from quarantine", Toast.LENGTH_SHORT).show()
        render()
    }

    override fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }

    override fun pickFolderToScan() {
        try {
            folderPickLauncher.launch(null)
        } catch (_: Exception) {
            Toast.makeText(this, "No folder picker available", Toast.LENGTH_SHORT).show()
        }
    }

    private fun scanFolder(uri: android.net.Uri) {
        Toast.makeText(this, "Scanning folder…", Toast.LENGTH_SHORT).show()
        Thread {
            SignatureDb.load(this)
            val result = try {
                StorageScanner.scan(this, uri) { _, _ -> }
            } catch (_: Exception) {
                null
            }
            result?.files?.forEach { f ->
                val sha = f.sha256
                val match = f.match
                if (sha != null && match != null) {
                    Backend.reportDetection(sha, null, f.name, match, verdict = "flagged")
                }
            }
            runOnUiThread {
                StorageScanState.result = result
                if (stack.lastOrNull() is Screen.Storage) render() else go(Screen.Storage)
            }
        }.start()
    }

    /**
     * Parse the signature bundle off the main thread, then re-render so screens
     * showing the database version/size pick up the real numbers.
     */
    private fun loadSignaturesAsync() {
        Thread {
            SignatureDb.load(this)
            runOnUiThread { if (!isFinishing && !isDestroyed) render() }
        }.start()
    }

    // ---- signature sync ----------------------------------------------------
    override fun syncSignatures() {
        Toast.makeText(this, "Syncing signatures…", Toast.LENGTH_SHORT).show()
        Thread {
            // The database must be parsed before we can say which version we
            // hold, or we would ask for everything on every cold start.
            SignatureDb.load(this)
            val result = Backend.fetchSignatures(this, SignatureDb.version)

            // Merge off the UI thread: a full bundle is ~13k entries.
            val applied = (result as? SyncResult.Success)
                ?.takeIf { !it.update.isEmpty }
                ?.let { SignatureDb.applyUpdate(this, it.update) }

            // New definitions may name an app already installed. Re-check the
            // hashes we already hold rather than waiting for the user to think
            // of running a scan.
            val newThreats = if (applied != null) DeviceScanner.rematchWithCurrentSignatures() else emptyList()

            runOnUiThread {
                when (result) {
                    is SyncResult.Unreachable ->
                        Toast.makeText(this, "Sync failed — backend unreachable", Toast.LENGTH_SHORT).show()
                    // Not a network problem: the response was served but its
                    // signature did not check out, so someone may be tampering
                    // with the connection. Say so rather than hiding it.
                    is SyncResult.Rejected ->
                        Toast.makeText(
                            this,
                            "Sync blocked — signature update failed verification and was discarded",
                            Toast.LENGTH_LONG
                        ).show()
                    is SyncResult.Success -> {
                        Prefs.lastSignatureSync = System.currentTimeMillis()
                        val u = result.update
                        val message = when {
                            // A rescan finding something outranks the update stats.
                            newThreats.isNotEmpty() ->
                                "${newThreats.size} installed app(s) flagged by new definitions"
                            applied == null ->
                                "Signatures already up to date (v${SignatureDb.version})"
                            u.full ->
                                "Signature database replaced — v${u.version}, $applied definitions"
                            else ->
                                "Updated to v${u.version} · +${u.added.size} new, −${u.removed.size} removed"
                        }
                        Toast.makeText(this, message, if (newThreats.isNotEmpty()) Toast.LENGTH_LONG else Toast.LENGTH_SHORT).show()
                        if (newThreats.isNotEmpty()) {
                            ThreatNotifier.notifyNewDetections(this, newThreats.map { it.name })
                        }
                        if (applied != null) render()
                    }
                }
            }
        }.start()
    }

    // ---- permissions -----------------------------------------------------
    private fun ensureNotificationPermission() {
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    // The permission has been required since API 23; minSdk is 28, so it is
    // always the runtime check that decides.
    private fun canDrawOverlays(): Boolean = Settings.canDrawOverlays(this)

    private fun requestOverlayPermission() {
        val intent = Intent(
            Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
            Uri.parse("package:$packageName")
        )
        try {
            startActivity(intent)
        } catch (_: Exception) {
            pendingShield = false
            Prefs.shieldOn = false
            Toast.makeText(this, "Overlay settings are unavailable on this device", Toast.LENGTH_SHORT).show()
            render()
        }
    }

    // ---- render ----------------------------------------------------------
    private fun render() {
        val screen = stack.last()
        val view = buildScreen(ui, this, screen)
        host.removeAllViews()
        host.addView(view, FrameLayout.LayoutParams(ui.MP, ui.MP))
        updateNavHighlight(screen)
    }

    // ---- bottom navigation ----------------------------------------------
    private fun buildNavBar(): LinearLayout {
        val bar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(ui.NAVBAR)
            setPadding(ui.dp(8), ui.dp(6), ui.dp(8), ui.dp(4))
        }

        val items = listOf(
            Triple(R.drawable.ic_nav_home, "Home") { reset(Screen.Dashboard) },
            Triple(R.drawable.ic_nav_apps, "Apps") { reset(Screen.Apps("all")) },
            Triple(R.drawable.ic_nav_scan, "Scan") { reset(Screen.Scan) },
            Triple(R.drawable.ic_nav_shield, "Protect") { reset(Screen.Protection) }
        )
        items.forEach { (iconRes, label, action) ->
            val item = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER
                isClickable = true
                setOnClickListener { action() }
            }
            val icon = ImageView(this).apply { setImageResource(iconRes) }
            item.addView(icon, LinearLayout.LayoutParams(ui.dp(22), ui.dp(22)))
            val tv = ui.text(label, 10, ui.roboto(500), ui.FAINT).apply {
                gravity = Gravity.CENTER
            }
            item.addView(tv, LinearLayout.LayoutParams(ui.WC, ui.WC).apply { topMargin = ui.dp(3) })
            bar.addView(item, LinearLayout.LayoutParams(0, ui.MP, 1f))
            tabs.add(NavTab(item, icon, tv))
        }
        return bar
    }

    private fun updateNavHighlight(screen: Screen) {
        val active = when (screen) {
            is Screen.Dashboard -> 0
            is Screen.Apps, is Screen.Detail -> 1
            is Screen.Scan, is Screen.Apk, is Screen.Storage -> 2
            is Screen.Protection -> 3
            else -> -1
        }
        tabs.forEachIndexed { i, tab ->
            val color = if (i == active) ui.CY else ui.FAINT
            tab.icon.setColorFilter(color, PorterDuff.Mode.SRC_IN)
            tab.label.setTextColor(color)
        }
    }
}
