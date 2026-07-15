package com.sentinel.antivirus.ui.screens

import android.view.Gravity
import android.view.View
import android.widget.FrameLayout
import android.widget.LinearLayout
import com.sentinel.antivirus.R
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.data.ApkScanState
import com.sentinel.antivirus.data.RiskEngine
import com.sentinel.antivirus.data.SignatureDb
import com.sentinel.antivirus.ui.Nav

fun apkScreen(ui: Ui, nav: Nav): View = with(ui) {
    val root = col()
    root.pad(18, 14, 18, 90)
    root.add(backHeader(nav, "APK scanner", 20), MP, WC, bottom = dp(14))

    val result = ApkScanState.result

    // ---- picker (always shown; doubles as "scan another file") ----
    val pickBtn = row().apply {
        gravity = Gravity.CENTER
        background = rounded(CY, 14)
        onTap { nav.pickApkForScan() }
    }
    pickBtn.addView(icon(R.drawable.ic_file, 16, ON_CY))
    pickBtn.addView(text(if (result == null) "Choose a file to scan" else "Scan another file", 15, sg(600), ON_CY),
        LinearLayout.LayoutParams(WC, WC).apply { leftMargin = dp(8) })

    if (result == null) {
        // ---- empty state ----
        val empty = col().apply {
            gravity = Gravity.CENTER_HORIZONTAL
            background = rounded(CARD, 20, BORDER, 1)
        }
        empty.pad(22, 30, 22, 30)
        val tile = FrameLayout(ctx).apply { background = rounded(alpha(PU, 0.14f), 16) }
        tile.addView(icon(R.drawable.ic_apk_box, 30, PU), FrameLayout.LayoutParams(dp(30), dp(30), Gravity.CENTER))
        empty.addView(tile, LinearLayout.LayoutParams(dp(64), dp(64)))
        empty.add(text("Scan a file before you trust it", 16, sg(600), TEXT).apply { gravity = Gravity.CENTER }, WC, WC, top = dp(14))
        empty.add(
            text(
                "The file is hashed (MD5 + SHA-256) and checked against the local signature database. Try an EICAR test file to see a detection.",
                12, roboto(400), MUTED, lineHeightMul = 1.45f
            ).apply { gravity = Gravity.CENTER }, MP, WC, top = dp(6)
        )
        root.add(empty, MP, WC, bottom = dp(14))
        root.add(pickBtn, MP, dp(46))
        return@with scroll(root)
    }

    // ---- scanned file ----
    val fileCard = row().apply { background = rounded(CARD_ALT, 14, BORDER_FAINT, 1) }
    fileCard.pad(15, 13, 15, 13)
    fileCard.addView(icon(R.drawable.ic_file, 20, PU))
    val fileCol = col()
    fileCol.addView(text(result.fileName, 13, jb(500), TEXT))
    fileCol.addView(text(result.sizeLabel, 11, roboto(400), MUTED))
    fileCard.add(fileCol, 0, WC, weight = 1f, left = dp(11))
    root.add(fileCard, MP, WC, bottom = dp(14))

    val match = result.match
    val pillText = 0xFF07121A.toInt()

    if (match != null) {
        // ---- verdict hero: signature match ----
        val c = RiskEngine.severityColor(match.severity)
        val hero = row().apply { background = radialCard(c, 0.16f, 18, alpha(c, 0.4f), centerX = 0.8f) }
        hero.pad(20, 20, 20, 20)
        // A hash match is a fact, not a score. This used to render a hard-coded
        // "98 RISK" for every match, which invented a precision the scanner
        // never computed — a picked file has no behavior to score.
        hero.addView(ring(96, 8, 100f, c, "!", 30, "MATCH", 9))
        val heroRight = col()
        heroRight.addView(text(match.category, 12, roboto(600), pillText, upper = true).apply {
            background = rounded(c, 8); setPadding(dp(11), dp(4), dp(11), dp(4))
        })
        heroRight.add(
            text("Do not install. File hash matched signature ${match.name}.", 13, roboto(400), SUBTLE, lineHeightMul = 1.45f),
            MP, WC, top = dp(10)
        )
        hero.add(heroRight, 0, WC, weight = 1f, left = dp(18))
        root.addView(hero, LinearLayout.LayoutParams(MP, WC))
    } else {
        // ---- verdict hero: clean ----
        val hero = row().apply { background = radialCard(GR, 0.13f, 18, alpha(GR, 0.3f), centerX = 0.8f) }
        hero.pad(20, 20, 20, 20)
        hero.addView(ring(96, 8, 4f, GR, "OK", 26, "CLEAN", 9))
        val heroRight = col()
        heroRight.addView(text("NO MATCH", 12, roboto(600), pillText).apply {
            background = rounded(GR, 8); setPadding(dp(11), dp(4), dp(11), dp(4))
        })
        heroRight.add(
            text(
                "No signature match against the local database. This does not guarantee the file is safe.",
                13, roboto(400), SUBTLE, lineHeightMul = 1.45f
            ), MP, WC, top = dp(10)
        )
        hero.add(heroRight, 0, WC, weight = 1f, left = dp(18))
        root.addView(hero, LinearLayout.LayoutParams(MP, WC))
    }

    // ---- APK metadata grid (when the file parsed as an APK) ----
    val meta = result.meta
    if (meta != null) {
        val metas = listOf(
            MetaItem("Package", meta.pkg, TEXT),
            MetaItem("Version", meta.versionName, TEXT),
            MetaItem("Target SDK", "API ${meta.targetSdk}", if (meta.targetSdk in 1..28) AM else TEXT),
            MetaItem("Min SDK", "API ${meta.minSdk}", TEXT)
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
    } else {
        root.add(
            text("Not a valid APK — scanned as a plain file.", 12, roboto(400), MUTED),
            MP, WC, top = dp(12)
        )
    }

    // ---- hashes & database ----
    val borderColor = if (match != null) alpha(RiskEngine.severityColor(match.severity), 0.3f) else alpha(GR, 0.25f)
    val sig = col().apply { background = rounded(CARD_ALT, 16, borderColor, 1) }
    sig.pad(16, 16, 16, 16)
    val sigHead = row()
    sigHead.add(text("Signature check", 14, sg(600), TEXT), weight = 1f)
    if (match != null) {
        sigHead.addView(text(match.severity, 12, roboto(600), pillText, upper = true).apply {
            background = rounded(RiskEngine.severityColor(match.severity), 8)
            setPadding(dp(10), dp(3), dp(10), dp(3))
        })
    } else {
        sigHead.addView(text("CLEAN", 12, roboto(600), pillText).apply {
            background = rounded(GR, 8); setPadding(dp(10), dp(3), dp(10), dp(3))
        })
    }
    sig.addView(sigHead, LinearLayout.LayoutParams(MP, WC))
    if (match != null) {
        sig.add(text(match.name, 15, sg(700), RiskEngine.severityColor(match.severity)), MP, WC, top = dp(10))
        sig.add(text("Category · ${match.category}   ·   Matched on ${match.matchedHashType.uppercase()}", 12, roboto(400), SUBTLE), MP, WC, top = dp(4))
    }
    sig.add(text("SHA-256 · ${result.sha256}", 11, jb(400), FAINT), MP, WC, top = dp(10))
    sig.add(text("MD5 · ${result.md5}", 11, jb(400), FAINT), MP, WC, top = dp(4))
    sig.add(
        text("Local signature database v${SignatureDb.version} · ${SignatureDb.entries.size} definitions", 11, roboto(400), MUTED),
        MP, WC, top = dp(6)
    )
    root.add(sig, MP, WC, top = dp(14))

    // ---- quarantine action (matched files only) ----
    if (match != null) {
        val qBtn = row().apply {
            gravity = Gravity.CENTER
            background = rounded(RiskEngine.severityColor(match.severity), 14)
            onTap { nav.quarantineScannedFile() }
        }
        qBtn.addView(text("Quarantine this file", 15, sg(600), 0xFF07121A.toInt()))
        root.add(qBtn, MP, dp(46), top = dp(16))
    }

    root.add(pickBtn, MP, dp(46), top = dp(12))

    scroll(root)
}
