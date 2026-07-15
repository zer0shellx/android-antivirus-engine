package com.sentinel.antivirus.ui.screens

import android.text.format.DateUtils
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.data.ApkScanner
import com.sentinel.antivirus.data.Quarantine
import com.sentinel.antivirus.data.RiskEngine
import com.sentinel.antivirus.ui.Nav

fun quarantineScreen(ui: Ui, nav: Nav): View = with(ui) {
    val records = Quarantine.all()

    val root = col()
    root.pad(18, 14, 18, 90)
    root.add(backHeader(nav, "Quarantine", 20), MP, WC, bottom = dp(6))
    root.add(
        text("Detected files are encrypted (AES-GCM) and isolated in a private vault.", 12, roboto(400), MUTED, lineHeightMul = 1.4f),
        MP, WC, bottom = dp(16)
    )

    if (records.isEmpty()) {
        val empty = col().apply {
            gravity = Gravity.CENTER_HORIZONTAL
            background = rounded(CARD, 20, BORDER, 1)
        }
        empty.pad(22, 34, 22, 34)
        empty.add(text("Vault is empty", 16, sg(600), TEXT).apply { gravity = Gravity.CENTER }, WC, WC)
        empty.add(
            text("Quarantined threats will appear here. Scan a file that matches a signature to add one.", 12, roboto(400), MUTED, lineHeightMul = 1.45f).apply { gravity = Gravity.CENTER },
            MP, WC, top = dp(6)
        )
        root.add(empty, MP, WC)
        return@with scroll(root)
    }

    records.forEach { r ->
        val c = RiskEngine.severityColor(r.severity)
        val card = col().apply { background = rounded(CARD, 16, alpha(c, 0.25f), 1) }
        card.pad(16, 14, 16, 14)

        val top = row().apply { gravity = Gravity.CENTER_VERTICAL }
        val mid = col()
        mid.addView(text(r.originalName, 14, sg(600), TEXT).apply {
            isSingleLine = true; ellipsize = android.text.TextUtils.TruncateAt.MIDDLE
        })
        mid.addView(text("${r.signatureName} · ${r.category}", 12, roboto(400), c), LinearLayout.LayoutParams(MP, WC).apply { topMargin = dp(2) })
        top.add(mid, 0, WC, weight = 1f)
        top.addView(text(r.severity, 10, jb(600), c, upper = true).apply {
            background = rounded(alpha(c, 0.14f), 6); setPadding(dp(8), dp(4), dp(8), dp(4))
        })
        card.addView(top, LinearLayout.LayoutParams(MP, WC))

        val when_ = DateUtils.getRelativeTimeSpanString(r.quarantinedAt).toString()
        card.add(text("${ApkScanner.sizeLabel(r.sizeBytes)} · quarantined $when_", 11, roboto(400), MUTED), MP, WC, top = dp(8))
        card.add(text("SHA-256 · ${r.sha256}", 10, jb(400), FAINT), MP, WC, top = dp(4))

        val del = row().apply {
            gravity = Gravity.CENTER
            background = rounded(CARD_ALT, 10, BORDER, 1)
            onTap { nav.deleteQuarantined(r.id) }
        }
        del.addView(text("Delete permanently", 13, sg(600), RD))
        card.add(del, MP, dp(40), top = dp(12))

        root.add(card, MP, WC, top = dp(10))
    }

    scroll(root)
}
