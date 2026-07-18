package com.sentinel.antivirus.ui.screens

import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.data.RiskEngine
import com.sentinel.antivirus.data.ServiceAnalyzer
import com.sentinel.antivirus.ui.Nav

fun foregroundScreen(ui: Ui, nav: Nav): View = with(ui) {
    val comp = RiskEngine.computed()
    // Apps that declare foreground / exported services, worst offenders first.
    val apps = RiskEngine.foregroundApps(comp)
        .sortedByDescending { ServiceAnalyzer.rank(ServiceAnalyzer.worstSeverity(it)) }
    val flaggedServices = ServiceAnalyzer.flaggedServiceCount(apps)

    val root = col()
    root.pad(18, 14, 18, 90)
    root.add(backHeader(nav, "Service analyzer", 20), MP, WC, bottom = dp(6))
    root.add(
        text(
            "Declared foreground & exported services. A service is flagged when its type doesn't match what the app is for — e.g. a flashlight running a camera service.",
            13, roboto(400), MUTED, lineHeightMul = 1.5f
        ), MP, WC, top = dp(2), bottom = dp(14)
    )

    // ---- summary ----
    val summary = row()
    fun stat(value: String, label: String, color: Int): LinearLayout {
        val t = col().apply { background = rounded(CARD, 14, BORDER_FAINT, 1) }
        t.pad(14, 13, 14, 13)
        t.addView(text(value, 22, sg(700), color))
        t.addView(text(label, 11, roboto(400), MUTED), LinearLayout.LayoutParams(WC, WC).apply { topMargin = dp(2) })
        return t
    }
    summary.add(stat(apps.size.toString(), "Apps with services", TEXT), 0, WC, weight = 1f, right = dp(5))
    summary.add(stat(flaggedServices.toString(), "Flagged services", if (flaggedServices > 0) RD else GR), 0, WC, weight = 1f, left = dp(5))
    root.add(summary, MP, WC, bottom = dp(16))

    if (apps.isEmpty()) {
        root.add(text("No app declares a foreground or exported service.", 13, roboto(400), MUTED), MP, WC)
        return@with scroll(root)
    }

    // ---- per-app analysis ----
    val listCol = col()
    apps.forEachIndexed { i, app ->
        val findings = ServiceAnalyzer.analyze(app)
        val worst = ServiceAnalyzer.worstSeverity(app)
        val suspicious = worst == "high" || worst == "medium"
        val worstColor = RiskEngine.severityColor(worst)

        val card = col().apply {
            background = rounded(CARD, 15, if (suspicious) alpha(worstColor, 0.3f) else BORDER_FAINT, 1)
            onTap { nav.openApp(app.id) }
        }
        card.pad(14, 14, 14, 14)

        val head = row()
        head.addView(appLogo(app.pkg, app.letter, app.iconBg.toInt(), 36, 10, 15))
        val mid = col()
        mid.addView(text(app.name, 14, sg(600), TEXT))
        mid.addView(text("${findings.size} service${if (findings.size == 1) "" else "s"} declared", 11, roboto(400), MUTED), LinearLayout.LayoutParams(MP, WC).apply { topMargin = dp(1) })
        head.add(mid, 0, WC, weight = 1f, left = dp(11), right = dp(11))
        head.addView(text(if (suspicious) "SUSPICIOUS" else "OK", 10, roboto(500), if (suspicious) worstColor else GR).apply {
            background = rounded(alpha(if (suspicious) worstColor else GR, 0.16f), 6); setPadding(dp(8), dp(3), dp(8), dp(3))
        })
        card.addView(head, LinearLayout.LayoutParams(MP, WC))

        // one sub-card per service
        findings.forEachIndexed { j, f ->
            card.add(serviceCard(ui, f), MP, WC, top = dp(if (j == 0) 12 else 8))
        }

        listCol.add(card, MP, WC, top = if (i == 0) 0 else dp(10))
    }
    root.addView(listCol, LinearLayout.LayoutParams(MP, WC))

    scroll(root)
}

/** One declared service, with its type, export/guard status and verdict. */
private fun serviceCard(ui: Ui, f: ServiceAnalyzer.Finding): LinearLayout = with(ui) {
    val color = RiskEngine.severityColor(f.severity)
    val clean = f.severity == "clean"

    val box = col().apply { background = rounded(CARD_ALT, 12, BORDER_FAINT, 1) }
    box.pad(12, 11, 12, 11)

    val top = row()
    top.add(text(f.serviceName, 13, jb(500), TEXT), weight = 1f)
    top.addView(text(if (f.exported) "exported" else "internal", 10, roboto(500), if (f.exported) AM else GR).apply {
        background = rounded(alpha(if (f.exported) AM else GR, 0.14f), 6); setPadding(dp(7), dp(2), dp(7), dp(2))
    })
    box.addView(top, LinearLayout.LayoutParams(MP, WC))

    box.add(text("Type · ${f.type}", 11, roboto(400), MUTED), MP, WC, top = dp(5))
    box.add(text("Requires · ${if (f.requires.isEmpty()) "no permission" else f.requires.joinToString(" + ")}", 11, roboto(400), MUTED), MP, WC, top = dp(2))

    box.add(text((if (clean) "✓ " else "⚠ ") + f.reason, 11, roboto(500), color, lineHeightMul = 1.35f).apply {
        background = rounded(alpha(color, 0.10f), 8); setPadding(dp(10), dp(8), dp(10), dp(8))
    }, MP, WC, top = dp(9))

    return box
}
