package com.sentinel.antivirus.ui.screens

import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import com.sentinel.antivirus.core.StorageScanner
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.ui.Nav
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

fun storageScreen(ui: Ui, nav: Nav): View = with(ui) {
    val root = col()
    root.pad(18, 14, 18, 90)
    root.add(backHeader(nav, "Storage scanner", 20), MP, WC, bottom = dp(14))

    // summary
    val summary = col().apply { background = rounded(CARD, 16, BORDER, 1) }
    summary.pad(16, 16, 16, 16)
    val inspectedRow = row()
    inspectedRow.add(text("Status", 12, roboto(400), MUTED), weight = 1f)
    val statusVal = text("Scanning…", 13, jb(600), TEXT)
    inspectedRow.addView(statusVal)
    summary.addView(inspectedRow, LinearLayout.LayoutParams(MP, WC))
    val scopeRow = row()
    scopeRow.add(text("Scope", 12, roboto(400), MUTED), weight = 1f)
    scopeRow.addView(text("Scoped storage · accessible dirs", 12, roboto(500), SUBTLE))
    summary.add(scopeRow, MP, WC, top = dp(8))
    root.add(summary, MP, WC, bottom = dp(16))

    val listCol = col()
    root.addView(listCol, LinearLayout.LayoutParams(MP, WC))

    nav.launch {
        val files = withContext(Dispatchers.IO) { StorageScanner.scan(ui.ctx) }
        val suspicious = files.count { it.suspicious }
        statusVal.text = "${files.size} files · $suspicious suspicious"

        if (files.isEmpty()) {
            listCol.add(text("No accessible APK, DEX or archive files found. Scoped storage limits access to app-owned folders unless all-files access is granted.", 13, roboto(400), MUTED, lineHeightMul = 1.5f).apply {
                background = rounded(CARD_ALT, 14, BORDER_FAINT, 1); setPadding(dp(14), dp(12), dp(14), dp(12))
            }, MP, WC)
            return@launch
        }

        files.forEachIndexed { i, f ->
            val color = if (f.suspicious) RD else GR
            val card = row().apply {
                gravity = Gravity.CENTER_VERTICAL
                background = rounded(CARD_ALT, 14, if (f.suspicious) alpha(RD, 0.28f) else BORDER_FAINT, 1)
            }
            card.pad(13, 13, 13, 13)
            val typeBox = text(f.type, 10, jb(700), color).apply {
                gravity = Gravity.CENTER
                background = rounded(alpha(color, if (f.suspicious) 0.16f else 0.12f), 9)
            }
            card.addView(typeBox, LinearLayout.LayoutParams(dp(34), dp(34)))
            val mid = col()
            mid.addView(text(f.name, 13, jb(500), TEXT).apply {
                isSingleLine = true; ellipsize = TextUtils.TruncateAt.END
            })
            mid.addView(text("${f.path} · ${f.size}", 11, roboto(400), MUTED).apply {
                isSingleLine = true; ellipsize = TextUtils.TruncateAt.MIDDLE
            }, LinearLayout.LayoutParams(MP, WC).apply { topMargin = dp(1) })
            card.add(mid, 0, WC, weight = 1f, left = dp(11), right = dp(11))
            card.addView(text(if (f.suspicious) "SUSPECT" else "OK", 10, roboto(500), color).apply {
                background = rounded(alpha(color, if (f.suspicious) 0.16f else 0.12f), 6)
                setPadding(dp(8), dp(3), dp(8), dp(3))
            })
            listCol.add(card, MP, WC, top = if (i == 0) 0 else dp(9))
        }
    }

    scroll(root)
}
