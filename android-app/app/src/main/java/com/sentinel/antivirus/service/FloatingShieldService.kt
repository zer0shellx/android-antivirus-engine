package com.sentinel.antivirus.service

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.Color
import android.graphics.PixelFormat
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.SystemClock
import android.text.InputType
import android.view.Gravity
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.sentinel.antivirus.MainActivity
import com.sentinel.antivirus.R
import com.sentinel.antivirus.core.LinkScanner
import com.sentinel.antivirus.core.Prefs
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.data.Backend
import com.sentinel.antivirus.data.UrlReputation
import com.sentinel.antivirus.network.UrlVerdict
import kotlin.math.abs

/**
 * A persistent, draggable "shield" bubble drawn over other apps. Tapping it
 * opens an on-demand link-safety scanner so the user can vet a suspicious URL
 * from anywhere without leaving the app they're in.
 */
class FloatingShieldService : Service() {

    private lateinit var wm: WindowManager
    private lateinit var ui: Ui
    private var bubble: View? = null
    private var panel: View? = null
    private lateinit var bubbleParams: WindowManager.LayoutParams
    private val mainHandler = Handler(Looper.getMainLooper())
    private var linkScanGeneration = 0

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        ui = Ui(this)
        wm = getSystemService(WINDOW_SERVICE) as WindowManager
        createChannel()
        try {
            addBubble()
        } catch (e: Exception) {
            Prefs.init(this)
            Prefs.shieldOn = false
            stopSelf()
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        ServiceCompat.startForeground(
            this,
            NOTIF_ID,
            notification(),
            if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0
        )
        return START_STICKY
    }

    override fun onDestroy() {
        super.onDestroy()
        linkScanGeneration++
        mainHandler.removeCallbacksAndMessages(null)
        panel?.let { runCatching { wm.removeView(it) } }
        bubble?.let { runCatching { wm.removeView(it) } }
        panel = null
        bubble = null
    }

    // TYPE_PHONE was the pre-Oreo fallback; minSdk is 28, so it is unreachable.
    private fun overlayType(): Int = WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY

    // ---- bubble ----------------------------------------------------------
    private fun addBubble() {
        val view = buildBubble()
        val bubbleSize = ui.dp(58)
        bubbleParams = WindowManager.LayoutParams(
            bubbleSize,
            bubbleSize,
            overlayType(),
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS,
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            x = ui.dp(12)
            y = ui.dp(180)
        }
        view.setOnClickListener { togglePanel() }
        view.setOnTouchListener(dragListener())
        wm.addView(view, bubbleParams)
        bubble = view
    }

    private fun buildBubble(): View = with(ui) {
        val size = dp(58)
        val frame = FrameLayout(ctx).apply {
            background = circle(0xFF0E1B30.toInt()).apply { setStroke(dp(2), CY) }
            elevation = dp(8).toFloat()
        }
        val shield = tintedIcon(R.drawable.ic_nav_shield, 30, CY)
        frame.addView(shield, FrameLayout.LayoutParams(dp(30), dp(30), Gravity.CENTER))
        frame.layoutParams = FrameLayout.LayoutParams(size, size)
        frame
    }

    private fun dragListener(): View.OnTouchListener {
        var downX = 0f
        var downY = 0f
        var startX = 0
        var startY = 0
        var moved = false
        var downAt = 0L
        val slop = ui.dp(8)
        return View.OnTouchListener { view, e ->
            when (e.action) {
                MotionEvent.ACTION_DOWN -> {
                    downX = e.rawX; downY = e.rawY
                    startX = bubbleParams.x; startY = bubbleParams.y
                    moved = false; downAt = SystemClock.uptimeMillis()
                    true
                }
                MotionEvent.ACTION_MOVE -> {
                    val dx = e.rawX - downX
                    val dy = e.rawY - downY
                    if (abs(dx) > slop || abs(dy) > slop) moved = true
                    bubbleParams.x = startX + dx.toInt()
                    bubbleParams.y = startY + dy.toInt()
                    runCatching { wm.updateViewLayout(bubble, bubbleParams) }
                    true
                }
                MotionEvent.ACTION_UP -> {
                    if (!moved && SystemClock.uptimeMillis() - downAt < 250) view.performClick()
                    true
                }
                else -> false
            }
        }
    }

    // ---- scanner panel ---------------------------------------------------
    private fun togglePanel() {
        if (panel == null) showPanel() else hidePanel()
    }

    private fun hidePanel() {
        panel?.let { runCatching { wm.removeView(it) } }
        panel = null
    }

    private fun showPanel() = with(ui) {
        val screenW = resources.displayMetrics.widthPixels

        val card = col().apply { background = rounded(CARD, 22, BORDER, 1) }
        card.pad(18, 18, 18, 18)

        // header
        val header = row()
        val iconTile = FrameLayout(ctx).apply { background = rounded(alpha(CY, 0.14f), 11) }
        iconTile.addView(tintedIcon(R.drawable.ic_link, 20, CY), FrameLayout.LayoutParams(dp(20), dp(20), Gravity.CENTER))
        header.addView(iconTile, LinearLayout.LayoutParams(dp(38), dp(38)))
        val htext = col()
        htext.addView(text("Link scanner", 16, sg(600), TEXT))
        htext.addView(text("Check a link you're unsure about", 11, roboto(400), MUTED), LinearLayout.LayoutParams(WC, WC).apply { topMargin = dp(1) })
        header.add(htext, 0, WC, weight = 1f, left = dp(11))
        val close = FrameLayout(ctx).apply {
            background = rounded(CARD_ALT, 10, BORDER, 1)
            setOnClickListener { hidePanel() }
        }
        close.addView(tintedIcon(R.drawable.ic_close, 16, MUTED), FrameLayout.LayoutParams(dp(16), dp(16), Gravity.CENTER))
        header.addView(close, LinearLayout.LayoutParams(dp(32), dp(32)))
        card.addView(header, LinearLayout.LayoutParams(MP, WC))

        // input
        val input = EditText(ctx).apply {
            hint = "Paste a link to check…"
            setHintTextColor(FAINT)
            setTextColor(TEXT)
            textSize = 13f
            typeface = jb(400)
            background = rounded(CARD_ALT, 12, BORDER_FAINT, 1)
            setPadding(dp(13), dp(12), dp(13), dp(12))
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            maxLines = 2
            imeOptions = EditorInfo.IME_ACTION_DONE
        }
        card.add(input, MP, WC, top = dp(14))

        val result = col()

        val scanBtn = row().apply {
            gravity = Gravity.CENTER
            background = rounded(CY, 13)
            setOnClickListener {
                val q = input.text.toString().trim()
                if (q.isNotEmpty()) scanLink(q, result)
            }
        }
        scanBtn.addView(tintedIcon(R.drawable.ic_search_sm, 16, ON_CY))
        scanBtn.addView(text("Scan link", 15, sg(600), ON_CY).also { }, LinearLayout.LayoutParams(WC, WC).apply { leftMargin = dp(8) })
        card.add(scanBtn, MP, dp(46), top = dp(12))
        input.setOnEditorActionListener { _, actionId, _ ->
            if (actionId == EditorInfo.IME_ACTION_DONE) {
                val q = input.text.toString().trim()
                if (q.isNotEmpty()) scanLink(q, result)
                true
            } else false
        }

        card.add(result, MP, WC, top = dp(4))

        val scroll = ScrollView(ctx).apply {
            overScrollMode = View.OVER_SCROLL_NEVER
            addView(card, FrameLayout.LayoutParams(MP, WC))
        }

        val params = WindowManager.LayoutParams(
            screenW - dp(32),
            WindowManager.LayoutParams.WRAP_CONTENT,
            overlayType(),
            WindowManager.LayoutParams.FLAG_DIM_BEHIND,
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.TOP
            y = dp(70)
            dimAmount = 0.55f
        }
        scroll.isFocusableInTouchMode = true
        scroll.setOnKeyListener { _, keyCode, event ->
            if (keyCode == KeyEvent.KEYCODE_BACK && event.action == KeyEvent.ACTION_UP) {
                hidePanel(); true
            } else false
        }
        runCatching { wm.addView(scroll, params) }
        panel = scroll
    }

    private fun scanLink(rawUrl: String, container: LinearLayout) {
        val local = LinkScanner.scan(rawUrl)
        val generation = ++linkScanGeneration
        if (!local.valid) {
            renderResult(container, local)
            return
        }

        renderResult(container, local, checkingCloud = true)
        Thread {
            val cloud = Backend.checkUrl(local.url)
            mainHandler.post {
                if (generation == linkScanGeneration && container.isAttachedToWindow) {
                    renderResult(container, local, cloud)
                }
            }
        }.apply { isDaemon = true }.start()
    }

    private fun renderResult(
        container: LinearLayout,
        res: LinkScanner.Result,
        cloud: UrlReputation? = null,
        checkingCloud: Boolean = false
    ) = with(ui) {
        container.removeAllViews()

        if (!res.valid) {
            container.add(
                text("Enter a valid http:// or https:// web address.", 12, roboto(500), RD),
                MP, WC, top = dp(10)
            )
            return@with
        }

        val knownMalicious = cloud?.checked == true && cloud.malicious
        val displayColor = if (knownMalicious) RD else res.color
        val displayScore = if (knownMalicious) 100 else res.score
        val displayVerdict = if (knownMalicious) "Known malicious URL" else res.verdict
        val displayRatio = if (knownMalicious) "Google Safe Browsing match" else res.ratioLabel

        val verdictCard = row().apply {
            gravity = Gravity.CENTER_VERTICAL
            background = rounded(CARD_ALT, 16, alpha(displayColor, 0.33f), 1)
        }
        verdictCard.pad(16, 16, 16, 16)
        verdictCard.addView(scoreBadge(displayScore, displayColor, 56, 14, 20))
        val vtext = col()
        vtext.addView(text(displayVerdict, 15, sg(700), displayColor))
        vtext.addView(text(displayRatio, 12, roboto(400), MUTED), LinearLayout.LayoutParams(WC, WC).apply { topMargin = dp(2) })
        verdictCard.add(vtext, 0, WC, weight = 1f, left = dp(14))
        container.add(verdictCard, MP, WC, top = dp(12))

        val cloudText: String
        val cloudColor: Int
        when {
            checkingCloud -> {
                cloudText = "Checking Google Safe Browsing…"
                cloudColor = CY
            }
            knownMalicious -> {
                val kinds = cloud?.threatTypes?.joinToString(", ")
                    ?.takeIf { it.isNotEmpty() }
                    ?: "unsafe content"
                cloudText = "Listed by Google: $kinds"
                cloudColor = RD
            }
            cloud?.checked == true -> {
                cloudText = "Not listed by Google. This does not guarantee the link is safe."
                cloudColor = GR
            }
            cloud != null -> {
                cloudText = if (cloud.reason == "not-configured") {
                    "Cloud reputation is not configured; local analysis is shown."
                } else {
                    "Cloud reputation is unavailable; local analysis is shown."
                }
                cloudColor = AM
            }
            else -> {
                cloudText = ""
                cloudColor = MUTED
            }
        }
        if (cloudText.isNotEmpty()) {
            val cloudCard = text(cloudText, 11, roboto(500), cloudColor).apply {
                background = rounded(alpha(cloudColor, 0.10f), 10, alpha(cloudColor, 0.24f), 1)
                setPadding(dp(11), dp(9), dp(11), dp(9))
            }
            container.add(cloudCard, MP, WC, top = dp(9))
        }

        val hits = res.signals.filter { it.hit }
        if (hits.isEmpty()) {
            container.add(text("No risk signals detected in this link.", 12, roboto(400), MUTED), MP, WC, top = dp(10))
        } else {
            hits.forEachIndexed { i, s ->
                val r = row().apply {
                    gravity = Gravity.CENTER_VERTICAL
                    background = rounded(CARD_ALT, 12, BORDER_FAINT, 1)
                }
                r.pad(12, 11, 12, 11)
                val mark = text("!", 12, sg(700), RD).apply {
                    gravity = Gravity.CENTER
                    background = rounded(alpha(RD, 0.16f), 6)
                }
                r.addView(mark, LinearLayout.LayoutParams(dp(20), dp(20)))
                r.add(text(s.label, 12, roboto(500), TEXT), 0, WC, weight = 1f, left = dp(11))
                r.addView(text("+${s.pts}", 12, jb(600), RD))
                container.add(r, MP, WC, top = if (i == 0) dp(10) else dp(7))
            }
        }
    }

    /**
     * Fuses the offline heuristic with VirusTotal's engine verdict into one
     * final score, then rebuilds the result: the combined verdict on top, a
     * trimmed VirusTotal summary (detections + community reputation — not the
     * whole raw report), and the offline signals that fired.
     */
    private fun renderCombined(
        container: LinearLayout,
        offline: LinkScanner.Result,
        vt: UrlVerdict.Report
    ) = with(ui) {
        container.removeAllViews()

        val finalScore = combinedScore(offline.score, vt)
        val (label, color) = verdictFor(finalScore)

        // ---- combined verdict ----
        val verdictCard = row().apply {
            gravity = Gravity.CENTER_VERTICAL
            background = rounded(CARD_ALT, 16, alpha(color, 0.33f), 1)
        }
        verdictCard.pad(16, 16, 16, 16)
        verdictCard.addView(scoreBadge(finalScore, color, 56, 14, 20))
        val vtext = col()
        vtext.addView(text(label, 15, sg(700), color))
        vtext.addView(text("Offline + VirusTotal combined", 12, roboto(400), MUTED), LinearLayout.LayoutParams(WC, WC).apply { topMargin = dp(2) })
        verdictCard.add(vtext, 0, WC, weight = 1f, left = dp(14))
        container.add(verdictCard, MP, WC, top = dp(12))

        // ---- VirusTotal summary (curated subset, not the full report) ----
        val vtColor = when {
            vt.malicious > 0 -> RD
            vt.suspicious > 0 -> AM
            else -> GR
        }
        val vtCard = col().apply { background = rounded(CARD_ALT, 13, alpha(vtColor, 0.28f), 1) }
        vtCard.pad(13, 12, 13, 12)
        vtCard.addView(text("VirusTotal", 11, jb(600), MUTED, upper = true))
        vtCard.add(text("${vt.flagged}/${vt.total} security engines flagged this link", 13, sg(600), vtColor), MP, WC, top = dp(4))
        vtCard.add(vtInfoRow("Malicious", vt.malicious.toString(), if (vt.malicious > 0) RD else MUTED), MP, WC, top = dp(9))
        vtCard.add(vtInfoRow("Suspicious", vt.suspicious.toString(), if (vt.suspicious > 0) AM else MUTED), MP, WC, top = dp(5))
        vtCard.add(vtInfoRow("Harmless / undetected", "${vt.harmless + vt.undetected}", MUTED), MP, WC, top = dp(5))
        if (vt.reputation != 0) {
            vtCard.add(vtInfoRow("Community reputation", vt.reputation.toString(), if (vt.reputation < 0) RD else GR), MP, WC, top = dp(5))
        }
        container.add(vtCard, MP, WC, top = dp(10))

        // ---- offline signals that fired ----
        val hits = offline.signals.filter { it.hit }
        if (hits.isNotEmpty()) {
            container.add(text("Offline signals", 11, jb(600), MUTED, upper = true), MP, WC, top = dp(12))
            hits.forEachIndexed { i, s ->
                val r = row().apply {
                    gravity = Gravity.CENTER_VERTICAL
                    background = rounded(CARD_ALT, 12, BORDER_FAINT, 1)
                }
                r.pad(12, 11, 12, 11)
                val mark = text("!", 12, sg(700), RD).apply {
                    gravity = Gravity.CENTER
                    background = rounded(alpha(RD, 0.16f), 6)
                }
                r.addView(mark, LinearLayout.LayoutParams(dp(20), dp(20)))
                r.add(text(s.label, 12, roboto(500), TEXT), 0, WC, weight = 1f, left = dp(11))
                r.addView(text("+${s.pts}", 12, jb(600), RD))
                container.add(r, MP, WC, top = if (i == 0) dp(8) else dp(7))
            }
        }
    }

    private fun vtInfoRow(label: String, value: String, valueColor: Int): LinearLayout = with(ui) {
        val r = row().apply { gravity = Gravity.CENTER_VERTICAL }
        r.add(text(label, 12, roboto(400), MUTED), 0, WC, weight = 1f)
        r.addView(text(value, 12, jb(600), valueColor))
        r
    }

    /**
     * VirusTotal is authoritative when it has data, so the combined score is the
     * higher of the two sources — a threat flagged by either must not be diluted
     * by the other. A single malicious engine is treated as dangerous.
     */
    private fun combinedScore(offline: Int, vt: UrlVerdict.Report): Int {
        val vtScore = when {
            vt.malicious > 0 -> (65 + vt.malicious * 5).coerceAtMost(100)
            vt.suspicious > 0 -> (38 + vt.suspicious * 5).coerceAtMost(55)
            else -> 0
        }
        return maxOf(offline, vtScore).coerceIn(0, 100)
    }

    private fun verdictFor(score: Int): Pair<String, Int> = when {
        score >= 60 -> "Dangerous" to ui.RD
        score >= 30 -> "Suspicious" to ui.AM
        else -> "Looks safe" to ui.GR
    }

    /** Small helper: a tinted ImageView (Ui.icon lives in a UI package we avoid importing here). */
    private fun tintedIcon(res: Int, sizeDp: Int, tint: Int): android.widget.ImageView =
        android.widget.ImageView(this).apply {
            setImageResource(res)
            setColorFilter(tint, android.graphics.PorterDuff.Mode.SRC_IN)
        }

    // ---- notification ----------------------------------------------------
    private fun createChannel() {
        // Channels are mandatory from API 26; minSdk is 28, so no guard.
        val ch = NotificationChannel(CHANNEL_ID, "Floating shield", NotificationManager.IMPORTANCE_MIN).apply {
            setShowBadge(false)
        }
        getSystemService(NotificationManager::class.java).createNotificationChannel(ch)
    }

    private fun notification(): android.app.Notification {
        val pi = PendingIntent.getActivity(
            this, 1, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_link)
            .setColor(Color.parseColor("#22D3EE"))
            .setContentTitle("Floating shield active")
            .setContentText("Tap the shield to scan a suspicious link")
            .setOngoing(true)
            .setShowWhen(false)
            .setPriority(NotificationCompat.PRIORITY_MIN)
            .setContentIntent(pi)
            .build()
    }

    companion object {
        private const val CHANNEL_ID = "sentinel_shield"
        private const val NOTIF_ID = 1002

        fun start(ctx: Context) {
            ContextCompat.startForegroundService(ctx, Intent(ctx, FloatingShieldService::class.java))
        }

        fun stop(ctx: Context) {
            ctx.stopService(Intent(ctx, FloatingShieldService::class.java))
        }
    }
}
