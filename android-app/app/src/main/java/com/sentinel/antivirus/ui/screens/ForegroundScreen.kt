package com.sentinel.antivirus.ui.screens

import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.data.RiskEngine
import com.sentinel.antivirus.ui.Nav

fun foregroundScreen(ui: Ui, nav: Nav): View = with(ui) {
    val comp = RiskEngine.computed()
    val apps = RiskEngine.foregroundApps(comp)

    val root = col()
    root.pad(18, 14, 18, 90)
    root.add(backHeader(nav, "Foreground services", 20), MP, WC, bottom = dp(6))
    root.add(
        text(
            "Persistent services that keep running with a notification. Suspicious when the type doesn't match the app's purpose.",
            13, roboto(400), MUTED, lineHeightMul = 1.5f
        ), MP, WC, top = dp(2), bottom = dp(16)
    )

    val listCol = col()
    apps.forEachIndexed { i, a ->
        val s = a.services.first()
        val card = col().apply {
            background = rounded(CARD, 15, if (s.flag) alpha(RD, 0.28f) else BORDER_FAINT, 1)
            onTap { nav.openApp(a.id) }
        }
        card.pad(14, 14, 14, 14)
        val head = row()
        head.addView(appLogo(a.pkg, a.letter, a.iconBg.toInt(), 36, 10, 15))
        val mid = col()
        mid.addView(text(a.name, 14, sg(600), TEXT))
        mid.addView(text("${s.name} · ${s.type}", 11, jb(400), MUTED), LinearLayout.LayoutParams(MP, WC).apply { topMargin = dp(1) })
        head.add(mid, 0, WC, weight = 1f, left = dp(11), right = dp(11))
        head.addView(text(if (s.flag) "SUSPICIOUS" else "normal", 10, roboto(500), if (s.flag) RD else GR).apply {
            background = rounded(if (s.flag) alpha(RD, 0.16f) else alpha(GR, 0.12f), 6)
            setPadding(dp(8), dp(3), dp(8), dp(3))
        })
        card.addView(head, LinearLayout.LayoutParams(MP, WC))
        val detail = if (s.flag) "${a.name} runs a persistent ${s.type} service — unusual for this app category."
        else "Standard ${s.type} service."
        card.add(text(detail, 12, roboto(400), SUBTLE, lineHeightMul = 1.4f), MP, WC, top = dp(9))
        listCol.add(card, MP, WC, top = if (i == 0) 0 else dp(10))
    }
    root.addView(listCol, LinearLayout.LayoutParams(MP, WC))

    scroll(root)
}
