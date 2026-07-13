package com.sentinel.antivirus.ui.screens

import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import com.sentinel.antivirus.R
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.ui.Nav

fun apkScreen(ui: Ui, nav: Nav): View = with(ui) {
    val pillText = 0xFF2A0808.toInt()

    val root = col()
    root.pad(18, 14, 18, 90)
    root.add(backHeader(nav, "APK scanner", 20), MP, WC, bottom = dp(14))

    // ---- selected file ----
    val fileCard = row().apply { background = rounded(CARD_ALT, 14, BORDER_FAINT, 1) }
    fileCard.pad(15, 13, 15, 13)
    fileCard.addView(icon(R.drawable.ic_file, 20, PU))
    val fileCol = col()
    fileCol.addView(text("system-update.apk", 13, jb(500), TEXT))
    fileCol.addView(text("7.4 MB · sideloaded", 11, roboto(400), MUTED))
    fileCard.add(fileCol, 0, WC, weight = 1f, left = dp(11))
    root.add(fileCard, MP, WC, bottom = dp(14))

    // ---- verdict hero ----
    val hero = row().apply { background = radialCard(RD, 0.16f, 18, alpha(RD, 0.4f), centerX = 0.8f) }
    hero.pad(20, 20, 20, 20)
    hero.addView(ring(96, 8, 98f, RD, "98", 30, "RISK", 9))
    val heroRight = col()
    heroRight.addView(text("MALWARE", 12, roboto(600), pillText).apply {
        background = rounded(RD, 8); setPadding(dp(11), dp(4), dp(11), dp(4))
    })
    heroRight.add(text("Do not install. Matches known banking trojan behavior.", 13, roboto(400), SUBTLE, lineHeightMul = 1.45f), MP, WC, top = dp(10))
    hero.add(heroRight, 0, WC, weight = 1f, left = dp(18))
    root.addView(hero, LinearLayout.LayoutParams(MP, WC))

    // ---- metadata grid ----
    val metas = listOf(
        MetaItem("Package", "com.system.update", RD),
        MetaItem("Signature", "Self-signed", RD),
        MetaItem("Target SDK", "API 24", AM),
        MetaItem("Exported", "6 components", RD),
        MetaItem("Certificate", "Untrusted", RD),
        MetaItem("Min SDK", "API 19", TEXT)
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
        root.add(gridRow, MP, WC, top = if (i == 0) dp(14) else dp(10))
        i += 2
    }

    // ---- VirusTotal ----
    val vt = col().apply { background = rounded(CARD_ALT, 16, alpha(RD, 0.3f), 1) }
    vt.pad(16, 16, 16, 16)
    val vtHead = row()
    vtHead.add(text("VirusTotal", 14, sg(600), TEXT), weight = 1f)
    vtHead.addView(text("54/68", 18, sg(700), RD))
    vt.addView(vtHead, LinearLayout.LayoutParams(MP, WC))
    vt.add(text("SHA-256 · a3f9c1e8b7d24f60a1c9e5f8b2d47a90c6e1f3b8d0a52c74e9f16b8d3c0a7e52", 11, jb(400), FAINT), MP, WC, top = dp(10))
    root.add(vt, MP, WC, top = dp(14))

    scroll(root)
}
