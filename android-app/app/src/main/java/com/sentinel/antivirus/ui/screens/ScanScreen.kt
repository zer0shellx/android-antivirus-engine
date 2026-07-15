package com.sentinel.antivirus.ui.screens

import android.animation.ValueAnimator
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.View
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.view.animation.LinearInterpolator
import com.sentinel.antivirus.R
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.data.AppCatalog
import com.sentinel.antivirus.data.DeviceScanner
import com.sentinel.antivirus.data.RiskEngine
import com.sentinel.antivirus.ui.Nav
import com.sentinel.antivirus.ui.RingView
import com.sentinel.antivirus.ui.Screen

fun scanScreen(ui: Ui, nav: Nav): View = with(ui) {
    val comp = RiskEngine.computed()
    val highRisk = RiskEngine.highRisk(comp).size
    val access = RiskEngine.accessibilityApps(comp).size

    val root = col()
    root.pad(18, 14, 18, 90)
    root.add(text("Scan", 24, sg(700), TEXT), MP, WC, top = dp(6), bottom = dp(16))

    // ---- scan card (idle <-> running) ----
    val card = FrameLayout(ctx).apply {
        background = rounded(CARD, 20, BORDER, 1)
        setPadding(dp(22), dp(22), dp(22), dp(22))
    }

    // idle content
    val idle = col().apply { gravity = Gravity.CENTER_HORIZONTAL }
    val dashed = View(ctx).apply {
        background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(Color.TRANSPARENT)
            setStroke(dp(2), alpha(CY, 0.4f), dp(6).toFloat(), dp(6).toFloat())
        }
    }
    val dashWrap = FrameLayout(ctx)
    dashWrap.addView(dashed, FrameLayout.LayoutParams(dp(96), dp(96)))
    dashWrap.addView(icon(R.drawable.ic_search, 34, CY).apply {
        layoutParams = FrameLayout.LayoutParams(dp(34), dp(34), Gravity.CENTER)
    })
    idle.addView(dashWrap, LinearLayout.LayoutParams(dp(96), dp(96)))
    idle.add(text("Full device scan", 16, sg(600), TEXT).apply { gravity = Gravity.CENTER }, WC, WC, top = dp(14))
    idle.add(text("${comp.size} apps · storage · behavior engine", 12, roboto(400), MUTED).apply { gravity = Gravity.CENTER }, WC, WC, top = dp(4))

    // running content
    val running = col().apply {
        gravity = Gravity.CENTER_HORIZONTAL
        visibility = View.GONE
    }
    val ringWrap = FrameLayout(ctx)
    val ringView = RingView(ctx).apply {
        progressColor = CY; trackColor = TRACK; strokeWidthPx = dp(8).toFloat(); progress = 0f
    }
    ringWrap.addView(ringView, FrameLayout.LayoutParams(dp(96), dp(96)))
    val pctText = text("0%", 22, sg(700), TEXT).apply { gravity = Gravity.CENTER }
    ringWrap.addView(pctText, FrameLayout.LayoutParams(WC, WC, Gravity.CENTER))
    running.addView(ringWrap, LinearLayout.LayoutParams(dp(96), dp(96)))
    val statusText = text("Preparing scan…", 12, roboto(400), MUTED).apply { gravity = Gravity.CENTER }
    running.add(statusText, WC, WC, top = dp(14))
    val summaryText = text("", 13, sg(600), TEXT).apply { gravity = Gravity.CENTER; visibility = View.GONE }
    running.add(summaryText, WC, WC, top = dp(6))

    val startBtn = row().apply {
        gravity = Gravity.CENTER
        background = rounded(CY, 14)
    }
    startBtn.addView(text("Start scan", 15, sg(600), ON_CY))

    startBtn.onTap {
        idle.visibility = View.GONE
        startBtn.visibility = View.GONE
        running.visibility = View.VISIBLE

        if (AppCatalog.loadedFromDevice) {
            // Real scan: hash every installed APK against the signature DB.
            Thread {
                val summary = DeviceScanner.run { i, total, app ->
                    ringView.post {
                        val p = if (total == 0) 100 else (i * 100 / total)
                        ringView.progress = p.toFloat()
                        pctText.text = "$p%"
                        statusText.text = "Hashing ${app.pkg}"
                    }
                }
                ringView.post {
                    val rescored = RiskEngine.computed()
                    ringView.progress = 100f
                    pctText.text = "100%"
                    // Report what was actually hashed, not what was attempted,
                    // and never hide failures: an app we could not read has not
                    // been checked, and the user needs to know that.
                    statusText.text = "Scan complete · ${summary.hashed} of ${summary.attempted} apps hashed"
                    summaryText.text = buildString {
                        append("${summary.matches} signature matches · ")
                        append("${RiskEngine.highRisk(rescored).size} high-risk apps")
                        if (summary.failed > 0) append(" · ${summary.failed} could not be scanned")
                    }
                    summaryText.setTextColor(if (summary.failed > 0) AM else TEXT)
                    summaryText.visibility = View.VISIBLE
                }
            }.start()
        } else {
            // Sample-data demo mode: no real APKs on disk to hash.
            val animator = ValueAnimator.ofInt(0, 100).apply {
                duration = 2250
                interpolator = LinearInterpolator()
            }
            animator.addUpdateListener { va ->
                val p = va.animatedValue as Int
                ringView.progress = p.toFloat()
                pctText.text = "$p%"
                val idx = minOf(comp.size - 1, (p / 100f * comp.size).toInt())
                statusText.text = "Analyzing ${comp[idx].pkg}"
                if (p >= 100) {
                    statusText.text = "Scan complete (demo data)"
                    summaryText.text = "$highRisk threats · $access accessibility apps"
                    summaryText.visibility = View.VISIBLE
                }
            }
            animator.start()
        }
    }

    card.addView(idle, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.WRAP_CONTENT))
    card.addView(running, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.WRAP_CONTENT))
    root.addView(card, LinearLayout.LayoutParams(MP, WC))

    // start button lives below the swappable content
    root.add(startBtn, MP, dp(46), top = dp(16))

    // ---- scanners ----
    root.add(sectionLabel("Scanners"), MP, WC, top = dp(22), bottom = dp(10))

    fun scannerCard(iconRes: Int, iconTint: Int, iconBg: Int, title: String, subtitle: String, tap: () -> Unit): LinearLayout {
        val cardRow = row().apply {
            gravity = Gravity.CENTER_VERTICAL
            background = rounded(CARD, 16, BORDER, 1)
            onTap(tap)
        }
        cardRow.pad(16, 16, 16, 16)
        val tile = LinearLayout(ctx).apply {
            gravity = Gravity.CENTER
            background = rounded(iconBg, 12)
        }
        tile.addView(icon(iconRes, 22, iconTint))
        cardRow.addView(tile, LinearLayout.LayoutParams(dp(44), dp(44)))
        val mid = col()
        mid.addView(text(title, 15, sg(600), TEXT))
        mid.addView(text(subtitle, 12, roboto(400), MUTED), LinearLayout.LayoutParams(MP, WC).apply { topMargin = dp(2) })
        cardRow.add(mid, 0, WC, weight = 1f, left = dp(14), right = dp(14))
        cardRow.addView(icon(R.drawable.ic_chevron, 18, MUTED))
        return cardRow
    }

    root.add(scannerCard(R.drawable.ic_apk_box, PU, alpha(PU, 0.14f), "APK scanner", "Pick an .apk to analyze before install") { nav.go(Screen.Apk) }, MP, WC, bottom = dp(10))
    root.add(scannerCard(R.drawable.ic_storage, CY, alpha(CY, 0.12f), "Storage scanner", "Find hidden APK, DEX & archive files") { nav.go(Screen.Storage) }, MP, WC)

    scroll(root)
}
