package com.sentinel.antivirus.ui.screens

import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.data.RiskEngine
import com.sentinel.antivirus.data.SampleData
import com.sentinel.antivirus.ui.Nav

fun permissionsScreen(ui: Ui, nav: Nav): View = with(ui) {
    val comp = RiskEngine.computed()
    val counts = RiskEngine.permCounts(comp)
    val maxC = (counts.firstOrNull()?.second ?: 1).coerceAtLeast(1)

    val dangerous = counts.count { SampleData.DANGEROUS.contains(it.first) }
    val special = counts.count { SampleData.SPECIAL.contains(it.first) }
    val normal = counts.size - dangerous - special

    val root = col()
    root.pad(18, 14, 18, 90)
    root.add(backHeader(nav, "Permission analyzer", 20), MP, WC, bottom = dp(14))

    // ---- summary tiles ----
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

    // ---- per-permission bars ----
    val listCol = col()
    counts.forEachIndexed { i, (perm, count) ->
        val color = RiskEngine.permColor(perm)
        val card = col().apply {
            background = rounded(CARD, 14, BORDER_FAINT, 1)
            onTap { nav.openPermission(perm) }
        }
        card.pad(15, 13, 15, 13)
        val head = row().apply { gravity = Gravity.CENTER_VERTICAL }
        val left = row()
        left.addView(View(ctx).apply { background = rounded(color, 2) }, LinearLayout.LayoutParams(dp(8), dp(8)))
        left.add(text(perm, 14, roboto(500), TEXT), left = dp(9))
        head.add(left, weight = 1f)
        head.addView(text("$count apps", 13, jb(600), SUBTLE))
        head.add(text("›", 17, roboto(400), FAINT), left = dp(8))
        card.add(head, MP, WC, bottom = dp(9))
        card.addView(progressBar(Math.round(count.toFloat() / maxC * 100), color, 6))
        listCol.add(card, MP, WC, top = if (i == 0) 0 else dp(9))
    }
    root.addView(listCol, LinearLayout.LayoutParams(MP, WC))

    scroll(root)
}
