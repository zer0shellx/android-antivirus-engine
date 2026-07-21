package com.sentinel.antivirus.ui.screens

import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.data.RiskEngine
import com.sentinel.antivirus.ui.Nav

fun accessibilityScreen(ui: Ui, nav: Nav): View = with(ui) {
    val comp = RiskEngine.computed()
    val apps = RiskEngine.accessibilityApps(comp)

    val root = col()
    root.pad(18, 14, 18, 90)
    root.add(backHeader(nav, "Accessibility abuse", 20), MP, WC, bottom = dp(6))
    root.add(
        text(
            "Accessibility grants full screen-reading and input control. Legit for assistive tools — a red flag for calculators, flashlights, and unknown apps.",
            13, roboto(400), MUTED, lineHeightMul = 1.5f
        ), MP, WC, top = dp(2), bottom = dp(16)
    )

    val listCol = col()
    apps.forEachIndexed { i, a ->
        val riskColor = RiskEngine.riskColor(a.score)
        val card = row().apply {
            gravity = Gravity.CENTER_VERTICAL
            background = rounded(CARD, 15, alpha(riskColor, 0.27f), 1)
            onTap { nav.openApp(a.id) }
        }
        card.pad(13, 13, 13, 13)
        card.addView(appLogo(a.pkg, a.letter, a.iconBg.toInt(), 44, 12, 18))
        val mid = col()
        mid.addView(text(a.name, 14, sg(600), TEXT))
        // "Declares", not "ENABLED": this comes from the app's manifest, which
        // says what it *can* ask for. Whether the user actually turned it on
        // lives in Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES, which we
        // don't read — so we must not claim it.
        mid.addView(text("Declares an accessibility service", 11, roboto(500), AM), LinearLayout.LayoutParams(MP, WC).apply { topMargin = dp(2) })
        card.add(mid, 0, WC, weight = 1f, left = dp(13), right = dp(13))
        card.addView(scoreBadge(a.score, riskColor, 40, 11, 15))
        listCol.add(card, MP, WC, top = if (i == 0) 0 else dp(9))
    }
    root.addView(listCol, LinearLayout.LayoutParams(MP, WC))

    scroll(root)
}
