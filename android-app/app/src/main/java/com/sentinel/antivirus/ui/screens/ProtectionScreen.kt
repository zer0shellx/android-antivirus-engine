package com.sentinel.antivirus.ui.screens

import android.animation.AnimatorSet
import android.animation.ObjectAnimator
import android.animation.ValueAnimator
import android.view.Gravity
import android.view.View
import android.widget.FrameLayout
import android.widget.LinearLayout
import com.sentinel.antivirus.R
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.data.ProtectionLog
import com.sentinel.antivirus.ui.Nav
import com.sentinel.antivirus.ui.Screen

private data class FeedItem(
    val title: String, val detail: String, val color: Int, val danger: Boolean, val time: String
)

fun protectionScreen(ui: Ui, nav: Nav): View = with(ui) {
    val on = nav.isProtectionOn()
    val accent = if (on) GR else RD

    val root = col()
    root.pad(18, 14, 18, 90)
    root.add(text("Real-time protection", 24, sg(700), TEXT), MP, WC, top = dp(6), bottom = dp(16))

    // ---- status card ----
    val status = row().apply {
        gravity = Gravity.CENTER_VERTICAL
        background = radialCard(accent, 0.12f, 20, alpha(accent, 0.27f), centerX = 0.5f)
    }
    status.pad(20, 20, 20, 20)

    val pulse = FrameLayout(ctx)
    if (on) {
        val ripple = View(ctx).apply { background = circle(alpha(GR, 0.2f)) }
        pulse.addView(ripple, FrameLayout.LayoutParams(dp(56), dp(56)))
        val sx = ObjectAnimator.ofFloat(ripple, View.SCALE_X, 0.7f, 1.2f)
        val sy = ObjectAnimator.ofFloat(ripple, View.SCALE_Y, 0.7f, 1.2f)
        val al = ObjectAnimator.ofFloat(ripple, View.ALPHA, 0.4f, 0f)
        listOf(sx, sy, al).forEach {
            it.duration = 1600
            it.repeatCount = ValueAnimator.INFINITE
            it.repeatMode = ValueAnimator.RESTART
        }
        AnimatorSet().apply { playTogether(sx, sy, al); start() }
    }
    val core = View(ctx).apply { background = circle(accent) }
    pulse.addView(core, FrameLayout.LayoutParams(dp(28), dp(28), Gravity.CENTER))
    status.addView(pulse, LinearLayout.LayoutParams(dp(56), dp(56)))

    val mid = col()
    mid.addView(text(if (on) "Protection active" else "Protection off", 17, sg(600), TEXT))
    // "checked as soon as it installs", not "instantly" — the check runs after
    // the install finishes, so it cannot prevent one.
    mid.addView(text(if (on) "Every new app is checked as soon as it installs" else "Your device is not being monitored", 12, roboto(400), MUTED), LinearLayout.LayoutParams(MP, WC).apply { topMargin = dp(2) })
    status.add(mid, 0, WC, weight = 1f, left = dp(14))

    val protToggle = toggleSwitch(on).apply { onTap { nav.requestSetProtection(!on) } }
    status.addView(protToggle, LinearLayout.LayoutParams(dp(52), dp(30)))
    root.addView(status, LinearLayout.LayoutParams(MP, WC))

    // ---- stats ----
    val statsRow = row()
    fun statCard(value: String, valueColor: Int, label: String): LinearLayout {
        val c = col().apply { background = rounded(CARD_ALT, 14, BORDER_FAINT, 1) }
        c.pad(14, 14, 14, 14)
        c.addView(text(value, 22, sg(700), valueColor))
        c.addView(text(label, 11, roboto(400), MUTED), LinearLayout.LayoutParams(WC, WC).apply { topMargin = dp(2) })
        return c
    }
    statsRow.add(statCard(ProtectionLog.vetted.toString(), CY, "Installs vetted"), 0, WC, weight = 1f, right = dp(5))
    statsRow.add(statCard(ProtectionLog.threats.toString(), RD, "Threats found"), 0, WC, weight = 1f, left = dp(5))
    root.add(statsRow, MP, WC, top = dp(14))

    // ---- controls ----
    root.add(sectionLabel("Security controls"), MP, WC, top = dp(22), bottom = dp(10))

    // passcode lock row
    val hasPass = nav.hasPasscode()
    val passRow = row().apply {
        gravity = Gravity.CENTER_VERTICAL
        background = rounded(CARD, 15, BORDER_FAINT, 1)
        onTap { nav.go(Screen.Lock("setup")) }
    }
    passRow.pad(14, 14, 14, 14)
    val passIcon = FrameLayout(ctx).apply { background = rounded(alpha(AM, 0.14f), 11) }
    passIcon.addView(icon(R.drawable.ic_lock, 22, AM), FrameLayout.LayoutParams(dp(22), dp(22), Gravity.CENTER))
    passRow.addView(passIcon, LinearLayout.LayoutParams(dp(40), dp(40)))
    val passMid = col()
    passMid.addView(text("Passcode lock", 15, sg(600), TEXT))
    passMid.addView(text("Required to turn protection off", 12, roboto(400), MUTED), LinearLayout.LayoutParams(MP, WC).apply { topMargin = dp(2) })
    passRow.add(passMid, 0, WC, weight = 1f, left = dp(14), right = dp(12))
    passRow.addView(text(if (hasPass) "SET" else "NOT SET", 10, jb(600), if (hasPass) GR else FAINT).apply {
        background = rounded(alpha(if (hasPass) GR else FAINT, if (hasPass) 0.14f else 0.12f), 6)
        setPadding(dp(8), dp(4), dp(8), dp(4))
    })
    root.add(passRow, MP, WC)

    // floating shield row
    val shieldOn = nav.isShieldOn()
    val shieldRow = row().apply {
        gravity = Gravity.CENTER_VERTICAL
        background = rounded(CARD, 15, BORDER_FAINT, 1)
        onTap { nav.requestSetShield(!nav.isShieldOn()) }
        contentDescription = "Floating link scanner, ${if (shieldOn) "on" else "off"}"
    }
    shieldRow.pad(12, 13, 12, 13)
    val shieldIcon = FrameLayout(ctx).apply { background = rounded(alpha(CY, 0.14f), 11) }
    shieldIcon.addView(icon(R.drawable.ic_nav_shield, 22, CY), FrameLayout.LayoutParams(dp(22), dp(22), Gravity.CENTER))
    shieldRow.addView(shieldIcon, LinearLayout.LayoutParams(dp(40), dp(40)))
    val shieldMid = col()
    shieldMid.addView(text("Floating link scanner", 14, sg(600), TEXT))
    shieldMid.addView(text("Check links over other apps", 11, roboto(400), MUTED), LinearLayout.LayoutParams(MP, WC).apply { topMargin = dp(2) })
    shieldRow.add(shieldMid, 0, WC, weight = 1f, left = dp(10), right = dp(10))
    val shieldToggle = toggleSwitch(shieldOn, CY).apply {
        contentDescription = "Floating link scanner, ${if (shieldOn) "on" else "off"}"
        onTap { nav.requestSetShield(!nav.isShieldOn()) }
    }
    shieldRow.addView(shieldToggle, LinearLayout.LayoutParams(dp(52), dp(30)))
    root.add(shieldRow, MP, WC, top = dp(10))

    // network firewall (local VPN) row
    val vpnOn = nav.isVpnOn()
    val vpnRow = row().apply {
        gravity = Gravity.CENTER_VERTICAL
        background = rounded(CARD, 15, BORDER_FAINT, 1)
        onTap { nav.requestSetVpn(!nav.isVpnOn()) }
        contentDescription = "DNS firewall, ${if (vpnOn) "on" else "off"}"
    }
    vpnRow.pad(12, 13, 12, 13)
    val vpnIcon = FrameLayout(ctx).apply { background = rounded(alpha(PU, 0.14f), 11) }
    vpnIcon.addView(icon(R.drawable.ic_nav_shield, 22, PU), FrameLayout.LayoutParams(dp(22), dp(22), Gravity.CENTER))
    vpnRow.addView(vpnIcon, LinearLayout.LayoutParams(dp(40), dp(40)))
    val vpnMid = col()
    vpnMid.addView(text("DNS firewall", 14, sg(600), TEXT))
    vpnMid.addView(text("Block known malware domains", 11, roboto(400), MUTED), LinearLayout.LayoutParams(MP, WC).apply { topMargin = dp(2) })
    vpnRow.add(vpnMid, 0, WC, weight = 1f, left = dp(10), right = dp(10))
    val vpnToggle = toggleSwitch(vpnOn, PU).apply {
        contentDescription = "DNS firewall, ${if (vpnOn) "on" else "off"}"
        onTap { nav.requestSetVpn(!nav.isVpnOn()) }
    }
    vpnRow.addView(vpnToggle, LinearLayout.LayoutParams(dp(52), dp(30)))
    root.add(vpnRow, MP, WC, top = dp(10))

    // ---- live monitor ----
    root.add(sectionLabel("Live monitor"), MP, WC, top = dp(22), bottom = dp(10))

    val realEvents = ProtectionLog.events()
    val feed = when {
        !on -> listOf(FeedItem("Monitoring paused", "Turn protection on to resume real-time analysis", FAINT, false, "now"))
        realEvents.isEmpty() -> listOf(FeedItem("Monitoring active", "Install an app to see it hashed and checked here", GR, false, "now"))
        else -> realEvents.map { e ->
            FeedItem(
                e.title, e.detail, if (e.danger) RD else GR, e.danger,
                android.text.format.DateUtils.getRelativeTimeSpanString(
                    e.at, System.currentTimeMillis(), android.text.format.DateUtils.MINUTE_IN_MILLIS
                ).toString()
            )
        }
    }

    val feedCol = col()
    feed.forEachIndexed { i, f ->
        val r = row().apply {
            gravity = Gravity.TOP
            background = rounded(CARD_ALT, 14, if (f.danger) alpha(RD, 0.25f) else BORDER_FAINT, 1)
        }
        r.pad(13, 13, 13, 13)
        r.addView(View(ctx).apply { background = circle(f.color) }, LinearLayout.LayoutParams(dp(8), dp(8)).apply { topMargin = dp(5) })
        val m = col()
        m.addView(text(f.title, 13, roboto(500), TEXT))
        m.addView(text(f.detail, 11, roboto(400), MUTED, lineHeightMul = 1.4f), LinearLayout.LayoutParams(MP, WC).apply { topMargin = dp(2) })
        r.add(m, 0, WC, weight = 1f, left = dp(12), right = dp(12))
        r.addView(text(f.time, 10, jb(400), FAINT))
        feedCol.add(r, MP, WC, top = if (i == 0) 0 else dp(8))
    }
    root.addView(feedCol, LinearLayout.LayoutParams(MP, WC))

    scroll(root)
}
