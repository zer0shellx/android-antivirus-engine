package com.sentinel.antivirus.ui.screens

import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.ui.Nav

private data class StorageFile(
    val type: String, val name: String, val path: String, val size: String,
    val color: Int, val danger: Boolean, val tag: String, val tagColor: Int
)

fun storageScreen(ui: Ui, nav: Nav): View = with(ui) {
    val root = col()
    root.pad(18, 14, 18, 90)
    root.add(backHeader(nav, "Storage scanner", 20), MP, WC, bottom = dp(14))

    // ---- summary ----
    val summary = col().apply { background = rounded(CARD, 16, BORDER, 1) }
    summary.pad(16, 16, 16, 16)
    fun summaryRow(label: String, value: String, valueColor: Int, mono: Boolean, top: Int) {
        val r = row()
        r.add(text(label, 12, roboto(400), MUTED), weight = 1f)
        r.addView(text(value, if (mono) 13 else 12, if (mono) jb(600) else roboto(500), valueColor))
        summary.add(r, MP, WC, top = top)
    }
    summaryRow("Files inspected", "1,284", TEXT, true, 0)
    summaryRow("Suspicious items", "3", RD, true, dp(8))
    summaryRow("Scope", "Scoped storage · Downloads", SUBTLE, false, dp(8))
    root.add(summary, MP, WC, bottom = dp(16))

    // ---- files ----
    val files = listOf(
        StorageFile("APK", "system_update_v2.apk", "/Download/.cache", "7.4 MB", RD, true, "HIDDEN", RD),
        StorageFile("DEX", "payload.dex", "/Android/data/.tmp", "1.1 MB", RD, true, "SUSPECT", RD),
        StorageFile("ZIP", "assets_bundle.zip", "/Download", "22 MB", AM, false, "ARCHIVE", AM),
        StorageFile("APK", "GBank_8.2.apk", "/Download", "62 MB", GR, false, "CLEAN", GR),
        StorageFile("JAR", "lib_helper.jar", "/Android/data", "340 KB", GR, false, "CLEAN", GR)
    )
    val listCol = col()
    files.forEachIndexed { i, f ->
        val card = row().apply {
            gravity = Gravity.CENTER_VERTICAL
            background = rounded(CARD_ALT, 14, if (f.danger) alpha(RD, 0.28f) else BORDER_FAINT, 1)
        }
        card.pad(13, 13, 13, 13)
        val typeBox = text(f.type, 10, jb(700), f.color).apply {
            gravity = Gravity.CENTER
            background = rounded(alpha(f.color, if (f.color == GR) 0.12f else 0.16f), 9)
        }
        card.addView(typeBox, LinearLayout.LayoutParams(dp(34), dp(34)))
        val mid = col()
        mid.addView(text(f.name, 13, jb(500), TEXT).apply {
            isSingleLine = true; ellipsize = TextUtils.TruncateAt.END
        })
        mid.addView(text("${f.path} · ${f.size}", 11, roboto(400), MUTED), LinearLayout.LayoutParams(MP, WC).apply { topMargin = dp(1) })
        card.add(mid, 0, WC, weight = 1f, left = dp(11), right = dp(11))
        card.addView(text(f.tag, 10, roboto(500), f.tagColor).apply {
            background = rounded(alpha(f.tagColor, if (f.tagColor == GR) 0.12f else 0.16f), 6)
            setPadding(dp(8), dp(3), dp(8), dp(3))
        })
        listCol.add(card, MP, WC, top = if (i == 0) 0 else dp(9))
    }
    root.addView(listCol, LinearLayout.LayoutParams(MP, WC))

    scroll(root)
}
