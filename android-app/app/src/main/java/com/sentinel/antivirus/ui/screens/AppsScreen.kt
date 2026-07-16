package com.sentinel.antivirus.ui.screens

import android.view.Gravity
import android.view.View
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.TextView
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.data.AppInfo
import com.sentinel.antivirus.data.RiskEngine
import com.sentinel.antivirus.data.SampleData
import com.sentinel.antivirus.data.VtCache
import com.sentinel.antivirus.network.VtResult
import com.sentinel.antivirus.ui.Nav
import com.sentinel.antivirus.ui.Screen

/** A permission/VT/sideload chip for an app row. */
private fun Ui.appChips(a: AppInfo): List<TextView> {
    val chips = mutableListOf<TextView>()
    if (a.perms.contains("Accessibility")) chips.add(chip("Accessibility", alpha(AM, 0.16f), AM))
    val vt = VtCache.results[a.pkg] as? VtResult.Report
    if (vt != null && vt.malicious > 0) chips.add(chip("VT ${vt.malicious}", alpha(RD, 0.16f), RD))
    if (a.installer == "Unknown source") chips.add(chip("Sideloaded", alpha(PU, 0.16f), PU))
    if (chips.isEmpty()) chips.add(chip(a.installer, alpha(GR, 0.12f), GR))
    return chips.take(3)
}

/** One row in the installed-apps list. */
fun Ui.appRow(a: AppInfo, tap: () -> Unit): LinearLayout {
    val rowV = row().apply {
        gravity = Gravity.CENTER_VERTICAL
        background = rounded(CARD, 16, BORDER, 1)
        onTap(tap)
    }
    rowV.pad(13, 12, 13, 12)
    rowV.addView(appIcon(a.letter, a.iconBg.toInt(), 46, 13, 19))

    val mid = col()
    mid.addView(text(a.name, 15, sg(600), TEXT).apply {
        isSingleLine = true; ellipsize = android.text.TextUtils.TruncateAt.END
    })
    mid.addView(text(a.pkg, 12, jb(400), MUTED).apply {
        isSingleLine = true; ellipsize = android.text.TextUtils.TruncateAt.END
    }, LinearLayout.LayoutParams(MP, WC).apply { topMargin = dp(2) })
    val chipRow = row()
    appChips(a).forEachIndexed { i, c -> chipRow.add(c, left = if (i == 0) 0 else dp(5)) }
    mid.add(chipRow, WC, WC, top = dp(7))
    rowV.add(mid, 0, WC, weight = 1f, left = dp(13), right = dp(13))

    rowV.addView(scoreBadge(a.score, RiskEngine.riskColor(a.score), 44, 12, 16))
    return rowV
}

fun appsScreen(ui: Ui, nav: Nav, filter: String): View = with(ui) {
    val comp = RiskEngine.computed()
    val list: List<AppInfo> = when (filter) {
        "highrisk" -> RiskEngine.highRisk(comp)
        "access" -> RiskEngine.accessibilityApps(comp)
        "vt" -> RiskEngine.vtApps(comp)
        "danger" -> comp.filter { a -> a.perms.count { SampleData.DANGEROUS.contains(it) } >= 3 }
        else -> comp
    }

    val root = col()
    root.pad(18, 14, 18, 90)

    root.add(text("Installed apps", 24, sg(700), TEXT), MP, WC, top = dp(6), bottom = dp(2))
    val countLabel = "${list.size} of ${comp.size} apps" + if (filter != "all") " · filtered" else ""
    root.add(text(countLabel, 13, roboto(400), MUTED), MP, WC, bottom = dp(14))

    // ---- filter chips ----
    val chipsRow = row()
    val filters = listOf(
        "all" to "All", "highrisk" to "High risk", "access" to "Accessibility",
        "danger" to "Dangerous perms", "vt" to "VirusTotal"
    )
    filters.forEachIndexed { i, (key, label) ->
        val on = key == filter
        val fchip = text(label, 13, roboto(500), if (on) ON_CY else SUBTLE).apply {
            background = rounded(if (on) CY else CARD, 11, if (on) CY else BORDER, 1)
            setPadding(dp(14), dp(8), dp(14), dp(8))
            onTap { nav.replaceTop(Screen.Apps(key)) }
        }
        chipsRow.add(fchip, left = if (i == 0) 0 else dp(8))
    }
    val chipScroll = HorizontalScrollView(ctx).apply {
        isHorizontalScrollBarEnabled = false
        overScrollMode = View.OVER_SCROLL_NEVER
        addView(chipsRow)
    }
    root.add(chipScroll, MP, WC, bottom = dp(14))

    // ---- list ----
    val listCol = col()
    list.forEachIndexed { i, a ->
        listCol.add(appRow(a) { nav.openApp(a.id) }, MP, WC, top = if (i == 0) 0 else dp(9))
    }
    root.addView(listCol, LinearLayout.LayoutParams(MP, WC))

    scroll(root)
}
