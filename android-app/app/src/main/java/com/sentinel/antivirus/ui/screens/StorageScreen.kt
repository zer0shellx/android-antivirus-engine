package com.sentinel.antivirus.ui.screens

import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.data.ApkScanner
import com.sentinel.antivirus.data.RiskEngine
import com.sentinel.antivirus.data.ScannedFile
import com.sentinel.antivirus.data.StorageScanState
import com.sentinel.antivirus.ui.Nav

fun storageScreen(ui: Ui, nav: Nav): View = with(ui) {
    val root = col()
    root.pad(18, 14, 18, 90)
    root.add(backHeader(nav, "Storage scanner", 20), MP, WC, bottom = dp(14))

    val result = StorageScanState.result

    val pickBtn = row().apply {
        gravity = Gravity.CENTER
        background = rounded(CY, 14)
        onTap { nav.pickFolderToScan() }
    }
    pickBtn.addView(text(if (result == null) "Choose a folder to scan" else "Scan another folder", 15, sg(600), ON_CY))

    if (result == null) {
        val empty = col().apply {
            gravity = Gravity.CENTER_HORIZONTAL
            background = rounded(CARD, 20, BORDER, 1)
        }
        empty.pad(22, 30, 22, 30)
        empty.add(text("Scan a folder for hidden threats", 16, sg(600), TEXT).apply { gravity = Gravity.CENTER }, WC, WC)
        empty.add(
            text(
                "Pick a folder (e.g. Downloads). Sentinel hashes every APK, DEX, JAR and archive inside it and checks each against the signature database.",
                12, roboto(400), MUTED, lineHeightMul = 1.45f
            ).apply { gravity = Gravity.CENTER }, MP, WC, top = dp(6)
        )
        root.add(empty, MP, WC, bottom = dp(14))
        root.add(pickBtn, MP, dp(46))
        return@with scroll(root)
    }

    // ---- summary ----
    val summary = col().apply { background = rounded(CARD, 16, BORDER, 1) }
    summary.pad(16, 16, 16, 16)
    fun summaryRow(label: String, value: String, valueColor: Int, mono: Boolean, top: Int) {
        val r = row()
        r.add(text(label, 12, roboto(400), MUTED), weight = 1f)
        r.addView(text(value, if (mono) 13 else 12, if (mono) jb(600) else roboto(500), valueColor))
        summary.add(r, MP, WC, top = top)
    }
    summaryRow("Files inspected", result.inspected.toString(), TEXT, true, 0)
    summaryRow("Threats found", result.suspicious.toString(), if (result.suspicious > 0) RD else GR, true, dp(8))
    summaryRow("Folder", result.folderName, SUBTLE, false, dp(8))
    root.add(summary, MP, WC, bottom = dp(16))

    if (result.files.isEmpty()) {
        root.add(text("No APK/DEX/archive files found in this folder.", 12, roboto(400), MUTED), MP, WC, bottom = dp(14))
        root.add(pickBtn, MP, dp(46))
        return@with scroll(root)
    }

    val listCol = col()
    result.files.forEachIndexed { i, f -> listCol.add(fileCard(ui, f), MP, WC, top = if (i == 0) 0 else dp(9)) }
    root.addView(listCol, LinearLayout.LayoutParams(MP, WC))

    root.add(pickBtn, MP, dp(46), top = dp(16))

    scroll(root)
}

private fun fileCard(ui: Ui, f: ScannedFile): LinearLayout = with(ui) {
    val m = f.match
    val color = if (m != null) RiskEngine.severityColor(m.severity) else GR
    val card = row().apply {
        gravity = Gravity.CENTER_VERTICAL
        background = rounded(CARD_ALT, 14, if (m != null) alpha(RD, 0.28f) else BORDER_FAINT, 1)
    }
    card.pad(13, 13, 13, 13)
    val typeBox = text(f.ext.uppercase(), 10, jb(700), color).apply {
        gravity = Gravity.CENTER
        background = rounded(alpha(color, if (m != null) 0.16f else 0.12f), 9)
    }
    card.addView(typeBox, LinearLayout.LayoutParams(dp(40), dp(34)))
    val mid = col()
    mid.addView(text(f.name, 13, jb(500), TEXT).apply {
        isSingleLine = true; ellipsize = TextUtils.TruncateAt.MIDDLE
    })
    val sub = if (m != null) "${m.name} · ${m.category}" else "${f.path} · ${ApkScanner.sizeLabel(f.sizeBytes)}"
    mid.addView(text(sub, 11, roboto(400), if (m != null) color else MUTED), LinearLayout.LayoutParams(MP, WC).apply { topMargin = dp(1) })
    card.add(mid, 0, WC, weight = 1f, left = dp(11), right = dp(11))
    card.addView(text(if (m != null) m.severity.uppercase() else "CLEAN", 10, roboto(500), color).apply {
        background = rounded(alpha(color, if (m != null) 0.16f else 0.12f), 6)
        setPadding(dp(8), dp(3), dp(8), dp(3))
    })
    return card
}
