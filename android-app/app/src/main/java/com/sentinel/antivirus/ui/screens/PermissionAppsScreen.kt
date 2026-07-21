package com.sentinel.antivirus.ui.screens

import android.view.View
import android.widget.LinearLayout
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.data.RiskEngine
import com.sentinel.antivirus.data.SampleData
import com.sentinel.antivirus.ui.Nav

/**
 * Every installed app that holds one permission, riskiest first. Reached by
 * tapping a permission in the analyzer (e.g. "Microphone"), so the user can see
 * exactly which apps can use that capability.
 */
fun permissionAppsScreen(ui: Ui, nav: Nav, perm: String): View = with(ui) {
    val apps = RiskEngine.computed().filter { it.perms.contains(perm) }

    val root = col()
    root.pad(18, 14, 18, 90)
    root.add(backHeader(nav, perm, 20), MP, WC, bottom = dp(4))

    val desc = SampleData.PERM_DESC[perm]
    val subtitle = buildString {
        if (desc != null) append("$desc · ")
        append("${apps.size} ")
        append(if (apps.size == 1) "app can use it" else "apps can use it")
    }
    root.add(text(subtitle, 13, roboto(400), MUTED, lineHeightMul = 1.4f), MP, WC, top = dp(2), bottom = dp(14))

    if (apps.isEmpty()) {
        root.add(
            text("No installed app currently holds this permission.", 13, roboto(400), MUTED),
            MP, WC, top = dp(20)
        )
    } else {
        val listCol = col()
        apps.forEachIndexed { i, a ->
            listCol.add(appRow(a) { nav.openApp(a.id) }, MP, WC, top = if (i == 0) 0 else dp(9))
        }
        root.addView(listCol, LinearLayout.LayoutParams(MP, WC))
    }

    scroll(root)
}
