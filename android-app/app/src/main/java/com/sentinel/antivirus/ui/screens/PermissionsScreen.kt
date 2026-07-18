package com.sentinel.antivirus.ui.screens

import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import com.sentinel.antivirus.R
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.data.RiskEngine
import com.sentinel.antivirus.data.SampleData
import com.sentinel.antivirus.ui.Nav
import com.sentinel.antivirus.ui.Screen

fun permissionsScreen(ui: Ui, nav: Nav): View = with(ui) {
    val comp = RiskEngine.computed()
    val counts = RiskEngine.permCounts(comp)
    val maxC = (counts.firstOrNull()?.second ?: 1).coerceAtLeast(1)

    val dangerous = counts.count { SampleData.DANGEROUS.contains(it.first) }
    val special = counts.count { SampleData.SPECIAL.contains(it.first) }
    val normal = counts.size - dangerous - special

    val root = col()
    root.pad(18, 14, 18, 90)
    root.add(backHeader(nav, "Permission analyzer", 20), MP, WC, bottom = dp(6))
    root.add(
        text("How many installed apps request each permission. Tap one to see exactly which apps.", 13, roboto(400), MUTED, lineHeightMul = 1.5f),
        MP, WC, bottom = dp(14)
    )

    // ---- summary tiles: distinct permission types by category ----
    val summary = row()
    fun sumTile(v: Int, label: String, c: Int): LinearLayout {
        val t = col().apply {
            gravity = Gravity.CENTER
            background = rounded(CARD_ALT, 11, BORDER_FAINT, 1)
        }
        t.pad(4, 10, 4, 10)
        t.addView(text(v.toString(), 17, sg(700), c).apply { gravity = Gravity.CENTER })
        t.addView(text(label, 10, roboto(400), MUTED).apply { gravity = Gravity.CENTER }, LinearLayout.LayoutParams(WC, WC).apply { topMargin = dp(1) })
        return t
    }
    summary.add(sumTile(dangerous, "Dangerous", RD), 0, WC, weight = 1f, right = dp(4))
    summary.add(sumTile(special, "Special", AM), 0, WC, weight = 1f, left = dp(4), right = dp(4))
    summary.add(sumTile(normal, "Normal", GR), 0, WC, weight = 1f, left = dp(4))
    root.add(summary, MP, WC, bottom = dp(16))

    if (counts.isEmpty()) {
        root.add(text("No permission data yet — the app list is still loading.", 13, roboto(400), MUTED), MP, WC)
        return@with scroll(root)
    }

    // ---- per-permission bars (tappable → app list) ----
    val listCol = col()
    counts.forEachIndexed { i, (perm, count) ->
        val color = RiskEngine.permColor(perm)
        val card = col().apply {
            background = rounded(CARD, 14, BORDER_FAINT, 1)
            onTap { nav.go(Screen.PermissionApps(perm)) }
        }
        card.pad(15, 13, 15, 13)

        val head = row()
        val left = row()
        left.addView(View(ctx).apply { background = rounded(color, 2) }, LinearLayout.LayoutParams(dp(8), dp(8)))
        left.add(text(perm, 14, roboto(500), TEXT), left = dp(9))
        left.add(text(RiskEngine.permLevel(perm), 9, jb(600), color, upper = true).apply {
            background = rounded(alpha(color, 0.14f), 5); setPadding(dp(6), dp(2), dp(6), dp(2))
        }, left = dp(8))
        head.add(left, weight = 1f)
        head.addView(text("$count apps", 13, jb(600), SUBTLE))
        head.addView(icon(R.drawable.ic_chevron, 16, FAINT), LinearLayout.LayoutParams(dp(16), dp(16)).apply {
            leftMargin = dp(6); gravity = Gravity.CENTER_VERTICAL
        })
        card.add(head, MP, WC, bottom = dp(9))
        card.addView(progressBar(Math.round(count.toFloat() / maxC * 100), color, 6))
        listCol.add(card, MP, WC, top = if (i == 0) 0 else dp(9))
    }
    root.addView(listCol, LinearLayout.LayoutParams(MP, WC))

    scroll(root)
}

/** Drill-down: every installed app that requests one permission, highest-risk first. */
fun permissionAppsScreen(ui: Ui, nav: Nav, perm: String): View = with(ui) {
    val comp = RiskEngine.computed()
    val apps = comp.filter { it.perms.contains(perm) }
    val color = RiskEngine.permColor(perm)

    val root = col()
    root.pad(18, 14, 18, 90)
    root.add(backHeader(nav, perm, 20), MP, WC, bottom = dp(10))

    // category + description
    val info = col().apply { background = rounded(CARD, 15, alpha(color, 0.25f), 1) }
    info.pad(15, 14, 15, 14)
    val infoHead = row()
    infoHead.add(text("${RiskEngine.permLevel(perm).uppercase()} permission", 12, sg(600), color), weight = 1f)
    infoHead.addView(text("${apps.size} app${if (apps.size == 1) "" else "s"}", 12, jb(600), SUBTLE))
    info.addView(infoHead, LinearLayout.LayoutParams(MP, WC))
    SampleData.PERM_DESC[perm]?.let {
        info.add(text(it, 12, roboto(400), MUTED, lineHeightMul = 1.4f), MP, WC, top = dp(4))
    }
    root.add(info, MP, WC, bottom = dp(14))

    if (apps.isEmpty()) {
        root.add(text("No installed app requests this permission.", 13, roboto(400), MUTED), MP, WC)
        return@with scroll(root)
    }

    val listCol = col()
    apps.forEachIndexed { i, a ->
        listCol.add(appRow(a) { nav.openApp(a.id) }, MP, WC, top = if (i == 0) 0 else dp(9))
    }
    root.addView(listCol, LinearLayout.LayoutParams(MP, WC))

    scroll(root)
}
