package com.sentinel.antivirus.ui.screens

import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import com.sentinel.antivirus.R
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.data.ApkScanState
import com.sentinel.antivirus.network.VtResult
import com.sentinel.antivirus.ui.Nav

fun apkScreen(ui: Ui, nav: Nav): View = with(ui) {
    val root = col()
    root.pad(18, 14, 18, 90)
    root.add(backHeader(nav, "APK scanner", 20), MP, WC, bottom = dp(14))

    // choose file
    val pickBtn = row().apply {
        gravity = Gravity.CENTER
        background = rounded(CY, 14)
        onTap { nav.requestPickApk() }
    }
    pickBtn.addView(icon(R.drawable.ic_apk_box, 18, ON_CY))
    pickBtn.addView(
        text("Choose an APK file", 15, sg(600), ON_CY),
        LinearLayout.LayoutParams(WC, WC).apply { leftMargin = dp(8) }
    )
    root.add(pickBtn, MP, dp(48))

    val name = ApkScanState.fileName
    if (name == null) {
        root.add(
            text(
                "Pick an .apk to compute its SHA-256 signature and check it against 70+ VirusTotal engines before you install it.",
                13, roboto(400), MUTED, lineHeightMul = 1.5f
            ), MP, WC, top = dp(16)
        )
        return@with scroll(root)
    }

    // selected file
    val fileCard = row().apply { background = rounded(CARD_ALT, 14, BORDER_FAINT, 1) }
    fileCard.pad(15, 13, 15, 13)
    fileCard.addView(icon(R.drawable.ic_file, 20, PU))
    val fileCol = col()
    fileCol.addView(text(name, 13, jb(500), TEXT).apply {
        isSingleLine = true; ellipsize = android.text.TextUtils.TruncateAt.END
    })
    fileCol.addView(text(ApkScanState.size ?: "—", 11, roboto(400), MUTED))
    fileCard.add(fileCol, 0, WC, weight = 1f, left = dp(11))
    root.add(fileCard, MP, WC, top = dp(16))

    // signature
    val hash = ApkScanState.hash
    root.add(text(if (hash != null) "SHA-256 · $hash" else "Computing signature…", 11, jb(400), FAINT).apply {
        background = rounded(CARD_ALT, 10, BORDER_FAINT, 1); setPadding(dp(12), dp(10), dp(12), dp(10))
    }, MP, WC, top = dp(10))

    // verdict
    when (val res = ApkScanState.result) {
        null -> {
            if (ApkScanState.scanning) {
                root.add(text("Querying VirusTotal…", 13, roboto(500), CY), MP, WC, top = dp(14))
            }
        }
        is VtResult.Report -> renderReport(ui, root, res)
        is VtResult.NotFound -> {
            root.add(text("Not previously seen on VirusTotal. Unknown file — treat with caution.", 13, roboto(400), MUTED, lineHeightMul = 1.4f).apply {
                background = rounded(CARD_ALT, 14, alpha(AM, 0.25f), 1); setPadding(dp(14), dp(12), dp(14), dp(12))
            }, MP, WC, top = dp(14))
        }
        is VtResult.Error -> {
            root.add(text("VirusTotal error: ${res.message}", 13, roboto(500), RD).apply {
                background = rounded(alpha(RD, 0.1f), 12); setPadding(dp(14), dp(12), dp(14), dp(12))
            }, MP, WC, top = dp(14))
        }
    }

    scroll(root)
}

private fun renderReport(ui: Ui, root: LinearLayout, res: VtResult.Report) = with(ui) {
    val flagged = res.malicious + res.suspicious
    val color = if (res.malicious > 0) RD else if (res.suspicious > 0) AM else GR
    val verdict = if (res.malicious > 0) "MALWARE" else if (res.suspicious > 0) "SUSPICIOUS" else "CLEAN"

    val card = col().apply { background = rounded(CARD_ALT, 16, alpha(color, 0.3f), 1) }
    card.pad(16, 16, 16, 16)
    val head = row()
    val hcol = col()
    hcol.addView(text("Detection ratio", 12, roboto(400), MUTED))
    hcol.addView(text(verdict, 12, roboto(600), color).apply {
        background = rounded(alpha(color, 0.16f), 6); setPadding(dp(8), dp(3), dp(8), dp(3))
    }, LinearLayout.LayoutParams(WC, WC).apply { topMargin = dp(6) })
    head.add(hcol, weight = 1f)
    head.addView(text("$flagged/${res.total}", 24, sg(700), color))
    card.addView(head, LinearLayout.LayoutParams(MP, WC))
    card.add(progressBar(if (res.total > 0) flagged * 100 / res.total else 0, color, 8), MP, WC, top = dp(12))

    val counts = row()
    fun stat(v: Int, label: String, c: Int): LinearLayout {
        val st = col().apply { gravity = Gravity.CENTER }
        st.addView(text(v.toString(), 18, sg(700), c).apply { gravity = Gravity.CENTER })
        st.addView(text(label, 10, roboto(400), MUTED).apply { gravity = Gravity.CENTER })
        return st
    }
    counts.add(stat(res.malicious, "Malicious", RD), 0, WC, weight = 1f)
    counts.add(stat(res.suspicious, "Suspicious", AM), 0, WC, weight = 1f)
    counts.add(stat(res.harmless + res.undetected, "Clean", GR), 0, WC, weight = 1f)
    card.add(counts, MP, WC, top = dp(14))
    root.add(card, MP, WC, top = dp(14))

    if (res.vendors.isNotEmpty()) {
        root.add(sectionLabel("Flagged by"), MP, WC, top = dp(16), bottom = dp(8))
        val list = col()
        res.vendors.forEachIndexed { i, (engine, verdictName) ->
            val r = row().apply { background = rounded(CARD_ALT, 10, BORDER_FAINT, 1) }
            r.pad(13, 10, 13, 10)
            r.add(text(engine, 13, roboto(500), SUBTLE), weight = 1f)
            r.addView(text(verdictName, 12, jb(500), RD))
            list.add(r, MP, WC, top = if (i == 0) 0 else dp(6))
        }
        root.addView(list, LinearLayout.LayoutParams(MP, WC))
    }
}
