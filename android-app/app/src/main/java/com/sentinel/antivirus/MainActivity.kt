package com.sentinel.antivirus

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.PorterDuff
import android.net.Uri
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
import android.provider.OpenableColumns
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import com.sentinel.antivirus.core.HashUtil
import com.sentinel.antivirus.core.Prefs
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.data.ApkScanState
import com.sentinel.antivirus.data.AppRepository
import com.sentinel.antivirus.network.VirusTotal
import com.sentinel.antivirus.service.FloatingShieldService
import com.sentinel.antivirus.service.ProtectionService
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

    private val pickApkLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri -> onApkPicked(uri) }

    private data class NavTab(val root: View, val icon: ImageView, val label: TextView)
    private val tabs = mutableListOf<NavTab>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Prefs.init(this)
        ui = Ui(this)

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

        // Resume any services that were left enabled.
        if (Prefs.protectionOn) {
            ProtectionService.start(this)
            ensureNotificationPermission()
        }
        if (Prefs.shieldOn && canDrawOverlays()) FloatingShieldService.start(this)

        stack.addLast(Screen.Dashboard)
        render()

        // Load the real installed-app inventory, then refresh the screen.
        lifecycleScope.launch {
            AppRepository.ensureLoaded(applicationContext)
            render()
        }
    }

    override fun onResume() {
        super.onResume()
        // The overlay permission is granted on a separate settings screen.
        if (pendingShield && canDrawOverlays()) {
            pendingShield = false
            enableShield()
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

    override fun launch(block: suspend () -> Unit) {
        lifecycleScope.launch { block() }
    }

    override fun requestPickApk() {
        runCatching { pickApkLauncher.launch(arrayOf("*/*")) }
    }

    private fun onApkPicked(uri: Uri?) {
        if (uri == null) return
        val (name, sizeBytes) = queryFileMeta(uri)
        ApkScanState.reset()
        ApkScanState.fileName = name
        ApkScanState.size = if (sizeBytes >= 1024 * 1024) "${sizeBytes / (1024 * 1024)} MB"
        else if (sizeBytes > 0) "${sizeBytes / 1024} KB" else "—"
        ApkScanState.scanning = true
        if (stack.last() is Screen.Apk) render()

        lifecycleScope.launch {
            val hash = withContext(Dispatchers.IO) {
                runCatching { contentResolver.openInputStream(uri)?.let { HashUtil.sha256OfStream(it) } }.getOrNull()
            }
            ApkScanState.hash = hash
            if (hash != null) ApkScanState.result = VirusTotal.fileReport(hash)
            ApkScanState.scanning = false
            if (stack.last() is Screen.Apk) render()
        }
    }

    private fun queryFileMeta(uri: Uri): Pair<String, Long> {
        var name = "file"
        var size = 0L
        runCatching {
            contentResolver.query(uri, null, null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    val ni = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (ni >= 0) name = c.getString(ni) ?: name
                    val si = c.getColumnIndex(OpenableColumns.SIZE)
                    if (si >= 0 && !c.isNull(si)) size = c.getLong(si)
                }
            }
        }
        return name to size
    }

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

    // ---- permissions -----------------------------------------------------
    private fun ensureNotificationPermission() {
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun canDrawOverlays(): Boolean =
        Build.VERSION.SDK_INT < 23 || Settings.canDrawOverlays(this)

    private fun requestOverlayPermission() {
        val intent = Intent(
            Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
            Uri.parse("package:$packageName")
        )
        startActivity(intent)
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
            is Screen.Scan, is Screen.Apk, is Screen.Storage, is Screen.VtScan -> 2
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
