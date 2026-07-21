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
import com.sentinel.antivirus.data.deep.Verdict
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
        // ---- verdict hero: no signature match, so the heuristics decide ----
        val v = result.verdict
        val score = v?.score ?: 0
        val (colour, label, blurb) = when (v?.verdict) {
            Verdict.HIGH_RISK -> Triple(
                RD, "HIGH RISK",
                "No signature match, but its code and permissions combine in ways that have no honest explanation. Do not install."
            )
            Verdict.SUSPICIOUS -> Triple(
                AM, "SUSPICIOUS",
                "No signature match. Some risky traits — read the reasons below and decide whether they fit what this app claims to do."
            )
            Verdict.UNKNOWN -> Triple(
                FAINT, "UNKNOWN",
                "This file could not be analysed, so it has NOT been checked. That is not the same as safe."
            )
            else -> Triple(
                GR, "NO MATCH",
                if (result.deepScanned)
                    "No signature match, and its code raised no rules. This does not guarantee the file is safe."
                else
                    "No signature match against the local database. Code was not analysed. This does not guarantee the file is safe."
            )
        }
        val hero = row().apply { background = radialCard(colour, 0.13f, 18, alpha(colour, 0.3f), centerX = 0.8f) }
        hero.pad(20, 20, 20, 20)
        hero.addView(
            if (v != null && v.verdict != Verdict.CLEAN && v.verdict != Verdict.UNKNOWN)
                ring(96, 8, score.toFloat(), colour, score.toString(), 28, "RISK", 9)
            else ring(96, 8, 4f, colour, if (v?.verdict == Verdict.UNKNOWN) "?" else "OK", 26, label.take(7), 9)
        )
        val heroRight = col()
        heroRight.addView(text(label, 12, roboto(600), pillText).apply {
            background = rounded(colour, 8); setPadding(dp(11), dp(4), dp(11), dp(4))
        })
        heroRight.add(text(blurb, 13, roboto(400), SUBTLE, lineHeightMul = 1.45f), MP, WC, top = dp(10))
        hero.add(heroRight, 0, WC, weight = 1f, left = dp(18))
        root.addView(hero, LinearLayout.LayoutParams(MP, WC))
    }

    // ---- why: the rules that fired ----
    if (result.hits.isNotEmpty()) {
        root.add(sectionLabel("Why"), MP, WC, top = dp(18), bottom = dp(10))
        val why = col()
        result.hits.forEachIndexed { i, hit ->
            val c = RiskEngine.severityColor(hit.rule.severity)
            val card = col().apply { background = rounded(CARD_ALT, 14, alpha(c, 0.25f), 1) }
            card.pad(14, 13, 14, 13)
            val head = row().apply { gravity = Gravity.CENTER_VERTICAL }
            head.add(text(hit.rule.name, 14, sg(600), TEXT), weight = 1f)
            head.addView(text("+${hit.rule.score}", 13, jb(600), c))
            card.addView(head, LinearLayout.LayoutParams(MP, WC))
            card.add(text(hit.rule.description, 12, roboto(400), MUTED, lineHeightMul = 1.4f), MP, WC, top = dp(6))
            // The literal strings we found, so the accusation is checkable
            // rather than something the user has to take on faith.
            if (hit.matchedStrings.isNotEmpty()) {
                card.add(
                    text(hit.matchedStrings.joinToString("\n") { "· ${it.take(60)}" }, 10, jb(400), FAINT, lineHeightMul = 1.35f),
                    MP, WC, top = dp(7)
                )
            }
            why.add(card, MP, WC, top = if (i == 0) 0 else dp(9))
        }
        root.addView(why, LinearLayout.LayoutParams(MP, WC))
    }

    // ---- what the deep scan saw ----
    if (result.deepScanned) {
        root.add(sectionLabel("Code analysis"), MP, WC, top = dp(18), bottom = dp(10))
        val deep = col().apply { background = rounded(CARD_ALT, 14, BORDER_FAINT, 1) }
        deep.pad(14, 13, 14, 13)
        fun line(k: String, v: String, c: Int = SUBTLE) {
            val r = row()
            r.add(text(k, 12, roboto(400), MUTED), weight = 1f)
            r.addView(text(v, 12, jb(500), c))
            deep.add(r, MP, WC, top = dp(4))
        }
        line("Native libraries", if (result.nativeLibs.isEmpty()) "none" else "${result.nativeLibs.size}", if (result.nativeLibs.isEmpty()) GR else AM)
        line(
            "Max entropy",
            "%.2f / 8.00".format(result.maxEntropy),
            if (result.maxEntropy > 7.8) AM else SUBTLE
        )
        if (result.maxEntropy > 7.8) {
            deep.add(
                text("High entropy suggests packed or encrypted content — sometimes a hidden payload, often just compressed media.", 11, roboto(400), MUTED, lineHeightMul = 1.4f),
                MP, WC, top = dp(7)
            )
        }
        root.add(deep, MP, WC)
    }

    // ---- ML zero-day model (from the deep-scan verdict) ----
    val mlp = result.verdict?.ml
    if (mlp != null && mlp.scored) {
        root.add(sectionLabel("ML zero-day model"), MP, WC, top = dp(18), bottom = dp(10))
        val pct = (mlp.probability * 100).toInt()
        val c = if (pct >= 85) RD else if (pct >= 30) AM else GR
        val card = col().apply { background = rounded(CARD_ALT, 14, BORDER_FAINT, 1) }
        card.pad(14, 13, 14, 13)
        val head = row().apply { gravity = Gravity.CENTER_VERTICAL }
        head.add(text("Malicious probability", 13, roboto(500), TEXT), weight = 1f)
        head.addView(text("$pct%", 15, jb(700), c))
        card.add(head, MP, WC, bottom = dp(9))
        card.addView(progressBar(pct, c, 6))
        if (mlp.topFactors.isNotEmpty()) {
            card.add(text("Top factors: ${mlp.topFactors.joinToString(", ")}", 11, roboto(400), MUTED, lineHeightMul = 1.4f), MP, WC, top = dp(9))
        }
        root.add(card, MP, WC)
    }

    // ---- cloud reputation (VirusTotal via the backend) ----
    val repv = result.verdict?.reputation
    if (repv != null && repv.checked) {
        root.add(sectionLabel("Cloud reputation"), MP, WC, top = dp(18), bottom = dp(10))
        val total = repv.malicious + repv.suspicious + repv.harmless + repv.undetected
        val c = if (repv.malicious >= 5) RD else if (repv.malicious >= 1) AM else GR
        val card = col().apply { background = rounded(CARD_ALT, 14, alpha(c, 0.22f), 1) }
        card.pad(14, 13, 14, 13)
        val head = row().apply { gravity = Gravity.CENTER_VERTICAL }
        head.add(text("VirusTotal engines", 13, roboto(500), TEXT), weight = 1f)
        head.addView(text("${repv.malicious} / $total flagged", 14, jb(600), c))
        card.addView(head, LinearLayout.LayoutParams(MP, WC))
        card.add(text("${repv.malicious} malicious · ${repv.suspicious} suspicious · ${repv.harmless} clean", 11, roboto(400), MUTED), MP, WC, top = dp(6))
        if (repv.flaggedIndicators.isNotEmpty()) {
            card.add(text("Flagged network indicators:", 11, roboto(500), RD), MP, WC, top = dp(8))
            card.add(text(repv.flaggedIndicators.joinToString("\n") { "· $it" }, 10, jb(400), FAINT, lineHeightMul = 1.35f), MP, WC, top = dp(3))
        }
        root.add(card, MP, WC)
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
