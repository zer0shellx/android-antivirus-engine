package com.sentinel.antivirus.ui.screens

import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import com.sentinel.antivirus.core.HashUtil
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.data.AppInfo
import com.sentinel.antivirus.data.RiskEngine
import com.sentinel.antivirus.data.SampleData
import com.sentinel.antivirus.data.VtCache
import com.sentinel.antivirus.network.VirusTotal
import com.sentinel.antivirus.network.VtResult
import com.sentinel.antivirus.ui.Nav
import com.sentinel.antivirus.ui.Screen
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

fun detailScreen(ui: Ui, nav: Nav, appId: String, tab: String): View = with(ui) {
    val comp = RiskEngine.computed()
    val app = comp.find { it.id == appId } ?: comp.first()
    val riskColor = RiskEngine.riskColor(app.score)
    val pillText = 0xFF07121A.toInt()

    val root = col()
    root.pad(0, 0, 0, 90)

    // ---- header ----
    val header = row()
    header.pad(18, 14, 18, 8)
    header.addView(backButton(nav))
    header.add(text("App analysis", 15, sg(600), MUTED), left = dp(12))
    root.addView(header, LinearLayout.LayoutParams(MP, WC))

    // ---- identity ----
    val ident = row()
    ident.pad(18, 8, 18, 0)
    ident.addView(appIcon(app.letter, app.iconBg.toInt(), 58, 16, 24))
    val idCol = col()
    idCol.addView(text(app.name, 20, sg(700), TEXT))
    idCol.addView(text(app.pkg, 12, jb(400), MUTED), LinearLayout.LayoutParams(MP, WC).apply { topMargin = dp(2) })
    ident.add(idCol, 0, WC, weight = 1f, left = dp(14))
    root.addView(ident, LinearLayout.LayoutParams(MP, WC))

    // ---- hero ----
    val hero = row().apply { background = radialCard(riskColor, 0.13f, 20, alpha(riskColor, 0.33f), centerX = 0.8f) }
    hero.pad(20, 20, 20, 20)
    val heroLp = LinearLayout.LayoutParams(MP, WC).apply { setMargins(dp(18), dp(16), dp(18), 0) }
    hero.addView(ring(112, 9, app.score.toFloat(), riskColor, app.score.toString(), 34, "RISK / 100", 9))
    val heroRight = col()
    heroRight.addView(text(RiskEngine.riskLabel(app.score), 12, roboto(600), pillText).apply {
        background = rounded(riskColor, 8)
        setPadding(dp(11), dp(4), dp(11), dp(4))
    })
    val verdict = when {
        app.score >= RiskEngine.threshold -> "Requests high-privilege permissions inconsistent with its category and matches known malicious patterns. Recommend uninstall."
        app.score >= 30 -> "Some sensitive permissions detected. Review what this app can access."
        else -> "Behaves within expected bounds for its category."
    }
    heroRight.add(text(verdict, 13, roboto(400), SUBTLE, lineHeightMul = 1.45f), MP, WC, top = dp(10))
    hero.add(heroRight, 0, WC, weight = 1f, left = dp(20))
    root.addView(hero, heroLp)

    // ---- tabs ----
    val tabDefs = listOf(
        "overview" to "Overview", "perms" to "Permissions", "services" to "Services",
        "vt" to "VirusTotal", "behavior" to "Behavior"
    )
    val tabsRow = row().apply { gravity = Gravity.BOTTOM }
    tabDefs.forEach { (key, label) ->
        val on = key == tab
        val tabCol = col().apply { onTap { nav.replaceTop(Screen.Detail(appId, key)) } }
        tabCol.addView(text(label, 13, sg(600), if (on) CY else FAINT).apply {
            setPadding(dp(12), dp(8), dp(12), dp(6))
        })
        tabCol.addView(View(ctx).apply {
            setBackgroundColor(if (on) CY else android.graphics.Color.TRANSPARENT)
        }, LinearLayout.LayoutParams(MP, dp(2)))
        tabsRow.add(tabCol, left = dp(2))
    }
    val tabsScroll = HorizontalScrollView(ctx).apply {
        isHorizontalScrollBarEnabled = false
        overScrollMode = View.OVER_SCROLL_NEVER
        addView(tabsRow)
    }
    root.addView(tabsScroll, LinearLayout.LayoutParams(MP, WC).apply { setMargins(dp(18), dp(16), dp(18), 0) })

    // ---- tab content ----
    val content = col()
    content.pad(18, 16, 18, 0)
    when (tab) {
        "perms" -> detailPerms(ui, app, content)
        "services" -> detailServices(ui, app, content)
        "vt" -> detailVt(ui, nav, app, content)
        "behavior" -> detailBehavior(ui, app, content)
        else -> detailOverview(ui, app, content)
    }
    root.addView(content, LinearLayout.LayoutParams(MP, WC))

    scroll(root)
}

private fun detailOverview(ui: Ui, app: AppInfo, content: LinearLayout) = with(ui) {
    val metas = listOf(
        MetaItem("Version", app.ver, TEXT),
        MetaItem("Package type", if (app.system) "System app" else "User app", TEXT),
        MetaItem("Installer", app.installer, if (app.installer == "Unknown source") RD else TEXT),
        MetaItem("Installed", app.installed, TEXT),
        MetaItem("Target SDK", "API ${app.target}", if (app.target < 29) AM else TEXT),
        MetaItem("Size", app.size, TEXT)
    )
    var i = 0
    while (i < metas.size) {
        val gridRow = row()
        val a = metas[i]
        gridRow.add(metaTile(a.k, a.v, a.c), 0, WC, weight = 1f, right = dp(5))
        if (i + 1 < metas.size) {
            val b = metas[i + 1]
            gridRow.add(metaTile(b.k, b.v, b.c), 0, WC, weight = 1f, left = dp(5))
        }
        content.add(gridRow, MP, WC, top = if (i == 0) 0 else dp(10))
        i += 2
    }
}

private fun detailPerms(ui: Ui, app: AppInfo, content: LinearLayout) = with(ui) {
    app.perms.forEachIndexed { i, p ->
        val color = RiskEngine.permColor(p)
        val rowV = row().apply {
            gravity = Gravity.CENTER_VERTICAL
            background = rounded(CARD_ALT, 13, BORDER_FAINT, 1)
        }
        rowV.pad(13, 13, 13, 13)
        rowV.addView(View(ctx).apply { background = rounded(color, 2) }, LinearLayout.LayoutParams(dp(8), dp(8)))
        val mid = col()
        mid.addView(text(p, 14, roboto(500), TEXT))
        mid.addView(text(SampleData.PERM_DESC[p] ?: "", 11, roboto(400), MUTED), LinearLayout.LayoutParams(MP, WC).apply { topMargin = dp(1) })
        rowV.add(mid, 0, WC, weight = 1f, left = dp(12))
        rowV.addView(text(RiskEngine.permLevel(p), 10, jb(500), color, upper = true).apply {
            background = rounded(alpha(color, 0.13f), 6); setPadding(dp(8), dp(3), dp(8), dp(3))
        })
        content.add(rowV, MP, WC, top = if (i == 0) 0 else dp(8))
    }
}

private fun detailServices(ui: Ui, app: AppInfo, content: LinearLayout) = with(ui) {
    if (app.services.isEmpty()) {
        content.addView(text("No declared services.", 13, roboto(400), MUTED))
        return@with
    }
    app.services.forEachIndexed { i, s ->
        val card = col().apply { background = rounded(CARD_ALT, 14, if (s.flag) alpha(RD, 0.28f) else BORDER_FAINT, 1) }
        card.pad(14, 14, 14, 14)
        val top = row()
        top.add(text(s.name, 13, jb(500), TEXT), weight = 1f)
        val exported = s.exported
        top.addView(text(if (exported) "exported" else "not exported", 10, roboto(500), if (exported) RD else GR, upper = false).apply {
            background = rounded(if (exported) alpha(RD, 0.16f) else alpha(GR, 0.12f), 6); setPadding(dp(8), dp(2), dp(8), dp(2))
        })
        card.addView(top, LinearLayout.LayoutParams(MP, WC))
        card.add(labeled("Type · ", s.type, SUBTLE), MP, WC, top = dp(6))
        val permColor = if (s.perms.any { SampleData.DANGEROUS.contains(it) || SampleData.SPECIAL.contains(it) }) RD else SUBTLE
        card.add(labeled("Requires · ", s.perms.joinToString(" + "), permColor), MP, WC, top = dp(3))
        if (s.flag) {
            card.add(text("⚠ Unusual combination for this app category", 11, roboto(500), RD).apply {
                background = rounded(alpha(RD, 0.10f), 8); setPadding(dp(10), dp(8), dp(10), dp(8))
            }, MP, WC, top = dp(9))
        }
        content.add(card, MP, WC, top = if (i == 0) 0 else dp(10))
    }
}

/** "label + value" where the label is muted and the value coloured. */
private fun Ui.labeled(label: String, value: String, valueColor: Int): View {
    val sb = android.text.SpannableStringBuilder()
    sb.append(label)
    val start = sb.length
    sb.append(value)
    sb.setSpan(android.text.style.ForegroundColorSpan(valueColor), start, sb.length, android.text.Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
    return text(sb, 12, roboto(400), MUTED)
}

private fun detailVt(ui: Ui, nav: Nav, app: AppInfo, content: LinearLayout) = with(ui) {
    val cached = VtCache.results[app.pkg]
    val hash = VtCache.hashes[app.pkg]

    fun runScan() {
        nav.launch {
            val h = VtCache.hashes[app.pkg]
                ?: app.sourceDir?.let { sd -> withContext(Dispatchers.IO) { HashUtil.sha256OfFile(sd) } }
                    ?.also { VtCache.hashes[app.pkg] = it }
            VtCache.results[app.pkg] =
                if (h == null) VtResult.Error("Can't read this app's APK") else VirusTotal.fileReport(h)
            nav.replaceTop(Screen.Detail(app.id, "vt"))
        }
    }

    if (hash != null) {
        content.add(text("SHA-256 · $hash", 11, jb(400), FAINT).apply {
            background = rounded(CARD_ALT, 10, BORDER_FAINT, 1); setPadding(dp(12), dp(10), dp(12), dp(10))
        }, MP, WC, bottom = dp(12))
    }

    fun scanButton(label: String) {
        val btn = row().apply {
            gravity = Gravity.CENTER
            background = rounded(CY, 13)
            onTap { runScan() }
        }
        btn.addView(text(label, 15, sg(600), ON_CY))
        content.add(btn, MP, dp(46), top = dp(4))
    }

    when (cached) {
        null -> {
            content.add(text("Check this app's signature against 70+ antivirus engines on VirusTotal.", 13, roboto(400), MUTED, lineHeightMul = 1.5f), MP, WC, bottom = dp(12))
            scanButton("Check on VirusTotal")
        }
        is VtResult.Report -> {
            val m = cached.malicious; val s = cached.suspicious
            val vtColor = if (m > 0) RD else if (s > 0) AM else GR
            val card = col().apply { background = rounded(CARD_ALT, 16, alpha(vtColor, 0.27f), 1) }
            card.pad(18, 18, 18, 18)
            val ratioRow = row()
            ratioRow.add(text("Detection ratio", 12, roboto(400), MUTED), weight = 1f)
            ratioRow.addView(text("${m + s}/${cached.total}", 22, sg(700), vtColor))
            card.addView(ratioRow, LinearLayout.LayoutParams(MP, WC))
            card.add(progressBar(if (cached.total > 0) (m + s) * 100 / cached.total else 0, vtColor, 8), MP, WC, top = dp(10))
            val statRow = row()
            fun vtStat(v: Int, label: String, c: Int): LinearLayout {
                val st = col().apply { gravity = Gravity.CENTER }
                st.addView(text(v.toString(), 18, sg(700), c).apply { gravity = Gravity.CENTER })
                st.addView(text(label, 10, roboto(400), MUTED).apply { gravity = Gravity.CENTER })
                return st
            }
            statRow.add(vtStat(m, "Malicious", RD), 0, WC, weight = 1f)
            statRow.add(vtStat(s, "Suspicious", AM), 0, WC, weight = 1f)
            statRow.add(vtStat(cached.harmless + cached.undetected, "Clean", GR), 0, WC, weight = 1f)
            card.add(statRow, MP, WC, top = dp(14))
            content.addView(card, LinearLayout.LayoutParams(MP, WC))

            if (cached.vendors.isNotEmpty()) {
                content.add(text("Flagged by", 12, sg(600), MUTED, letterSpacing = 0.03f, upper = true), MP, WC, top = dp(14), bottom = dp(8))
                cached.vendors.forEachIndexed { i, (engine, verdict) ->
                    val vrow = row().apply { background = rounded(CARD_ALT, 10, BORDER_FAINT, 1) }
                    vrow.pad(13, 10, 13, 10)
                    vrow.add(text(engine, 13, roboto(500), SUBTLE), weight = 1f)
                    vrow.addView(text(verdict, 12, jb(500), RD))
                    content.add(vrow, MP, WC, top = if (i == 0) 0 else dp(6))
                }
            } else {
                content.add(text("No engine flagged this app.", 12, roboto(400), MUTED), MP, WC, top = dp(12))
            }
        }
        is VtResult.NotFound -> {
            content.add(text("This app is not in the VirusTotal database yet.", 13, roboto(400), MUTED, lineHeightMul = 1.4f), MP, WC, bottom = dp(12))
            scanButton("Re-check")
        }
        is VtResult.Error -> {
            content.add(text("VirusTotal: ${cached.message}", 13, roboto(500), RD).apply {
                background = rounded(alpha(RD, 0.1f), 12); setPadding(dp(14), dp(12), dp(14), dp(12))
            }, MP, WC, bottom = dp(12))
            scanButton("Try again")
        }
    }
}

private fun detailBehavior(ui: Ui, app: AppInfo, content: LinearLayout) = with(ui) {
    content.add(text("Weighted indicators contributing to the risk score. Base score is 3.", 12, roboto(400), MUTED, lineHeightMul = 1.5f), MP, WC, bottom = dp(12))
    SampleData.WEIGHTS.forEachIndexed { i, w ->
        val on = w.test(app)
        val rowV = row().apply {
            gravity = Gravity.CENTER_VERTICAL
            background = rounded(if (on) BEHAVIOR_ON else CARD_ALT, 12, if (on) alpha(RD, 0.25f) else BORDER_FAINT, 1)
            alpha = if (on) 1f else 0.5f
        }
        rowV.pad(13, 13, 13, 13)
        val mark = text(if (on) "!" else "✓", 12, sg(700), if (on) RD else GR).apply {
            gravity = Gravity.CENTER
            background = rounded(if (on) alpha(RD, 0.16f) else alpha(GR, 0.12f), 6)
        }
        rowV.addView(mark, LinearLayout.LayoutParams(dp(20), dp(20)))
        rowV.add(text(w.label, 13, roboto(500), if (on) TEXT else MUTED), 0, WC, weight = 1f, left = dp(12))
        rowV.addView(text(if (on) "+${w.pts}" else "0", 13, jb(600), if (on) RD else FAINT))
        content.add(rowV, MP, WC, top = if (i == 0) 0 else dp(8))
    }
}
