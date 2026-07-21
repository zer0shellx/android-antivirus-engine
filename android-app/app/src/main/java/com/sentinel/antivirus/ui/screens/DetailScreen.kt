package com.sentinel.antivirus.ui.screens

import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.data.AppInfo
import com.sentinel.antivirus.data.RiskEngine
import com.sentinel.antivirus.data.SampleData
import com.sentinel.antivirus.data.ScanState
import com.sentinel.antivirus.data.SignatureDb
import com.sentinel.antivirus.data.deep.Verdict
import com.sentinel.antivirus.ui.Nav
import com.sentinel.antivirus.ui.Screen

fun detailScreen(ui: Ui, nav: Nav, appId: String, tab: String): View = with(ui) {
    val comp = RiskEngine.computed()
    val app = comp.find { it.id == appId } ?: comp.first()
    val unified = app.analysisVerdict
    val displayScore = unified?.score ?: app.score
    val riskColor = RiskEngine.riskColor(displayScore)
    val pillText = 0xFF07121A.toInt()

    val root = col()
    root.pad(0, 0, 0, 90)

    // ---- header ----
    val header = row()
    header.pad(18, 14, 18, 8)
    header.addView(backButton(nav))
    header.add(text("App analysis", 15, sg(600), MUTED), left = dp(12))
    root.addView(header, LinearLayout.LayoutParams(MP, WC))

    // ---- identity ----
    val ident = row()
    ident.pad(18, 8, 18, 0)
    ident.addView(appLogo(app.pkg, app.letter, app.iconBg.toInt(), 58, 16, 24))
    val idCol = col()
    idCol.addView(text(app.name, 20, sg(700), TEXT))
    idCol.addView(text(app.pkg, 12, jb(400), MUTED), LinearLayout.LayoutParams(MP, WC).apply { topMargin = dp(2) })
    ident.add(idCol, 0, WC, weight = 1f, left = dp(14))
    root.addView(ident, LinearLayout.LayoutParams(MP, WC))

    // ---- hero ----
    val hero = row().apply { background = radialCard(riskColor, 0.13f, 20, alpha(riskColor, 0.33f), centerX = 0.8f) }
    hero.pad(20, 20, 20, 20)
    val heroLp = LinearLayout.LayoutParams(MP, WC).apply { setMargins(dp(18), dp(16), dp(18), 0) }
    hero.addView(ring(112, 9, displayScore.toFloat(), riskColor, displayScore.toString(), 34, "RISK / 100", 9))
    val heroRight = col()
    heroRight.addView(text(unified?.verdict?.name?.replace('_', ' ') ?: RiskEngine.riskLabel(displayScore), 12, roboto(600), pillText).apply {
        background = rounded(riskColor, 8)
        setPadding(dp(11), dp(4), dp(11), dp(4))
    })
    val verdict = unified?.reasons?.take(2)?.joinToString(" ") ?: when {
        displayScore >= RiskEngine.threshold -> "Requests high-privilege permissions. Recommend review or uninstall."
        displayScore >= 30 -> "Some sensitive permissions were detected. Review what this app can access."
        else -> "Behaves within expected bounds for its category."
    }
    heroRight.add(text(verdict, 13, roboto(400), SUBTLE, lineHeightMul = 1.45f), MP, WC, top = dp(10))
    hero.add(heroRight, 0, WC, weight = 1f, left = dp(20))
    root.addView(hero, heroLp)

    // ---- remediation actions (flagged apps only) ----
    val flagged = app.sig != null ||
        unified?.verdict in setOf(Verdict.SUSPICIOUS, Verdict.HIGH_RISK, Verdict.MALICIOUS) ||
        displayScore >= RiskEngine.threshold
    if (flagged) {
        val ignored = com.sentinel.antivirus.core.Prefs.isIgnored(app.id)
        val actions = row()
        val actionsLp = LinearLayout.LayoutParams(MP, WC).apply { setMargins(dp(18), dp(12), dp(18), 0) }
        if (ignored) {
            actions.add(actionButton(ui, "Ignored — tap to restore", CARD_ALT, MUTED, BORDER) { nav.ignoreApp(app.id) }, 0, WC, weight = 1f)
        } else {
            if (!app.system) {
                actions.add(actionButton(ui, "Uninstall", RD, 0xFF2A0808.toInt(), RD) { nav.uninstallApp(app.pkg) }, 0, WC, weight = 1f, right = dp(6))
            }
            actions.add(actionButton(ui, "Ignore", CARD, MUTED, BORDER) { nav.ignoreApp(app.id) }, 0, WC, weight = 1f, left = if (!app.system) dp(6) else 0)
        }
        root.addView(actions, actionsLp)
    }

    // ---- tabs ----
    val tabDefs = listOf(
        "overview" to "Overview", "perms" to "Permissions", "services" to "Services",
        "signature" to "Signature", "behavior" to "Behavior"
    )
    val tabsRow = row().apply { gravity = Gravity.BOTTOM }
    tabDefs.forEach { (key, label) ->
        val on = key == tab
        val tabCol = col().apply { onTap { nav.replaceTop(Screen.Detail(appId, key)) } }
        tabCol.addView(text(label, 13, sg(600), if (on) CY else FAINT).apply {
            setPadding(dp(12), dp(8), dp(12), dp(6))
        })
        tabCol.addView(View(ctx).apply {
            setBackgroundColor(if (on) CY else android.graphics.Color.TRANSPARENT)
        }, LinearLayout.LayoutParams(MP, dp(2)))
        tabsRow.add(tabCol, left = dp(2))
    }
    val tabsScroll = HorizontalScrollView(ctx).apply {
        isHorizontalScrollBarEnabled = false
        overScrollMode = View.OVER_SCROLL_NEVER
        addView(tabsRow)
    }
    root.addView(tabsScroll, LinearLayout.LayoutParams(MP, WC).apply { setMargins(dp(18), dp(16), dp(18), 0) })

    // ---- tab content ----
    val content = col()
    content.pad(18, 16, 18, 0)
    when (tab) {
        "perms" -> detailPerms(ui, app, content)
        "services" -> detailServices(ui, app, content)
        "signature" -> detailSignature(ui, app, content)
        "behavior" -> detailBehavior(ui, app, content)
        else -> detailOverview(ui, app, content)
    }
    root.addView(content, LinearLayout.LayoutParams(MP, WC))

    scroll(root)
}

private fun detailOverview(ui: Ui, app: AppInfo, content: LinearLayout) = with(ui) {
    val metas = listOf(
        MetaItem("Version", app.ver, TEXT),
        MetaItem("Package type", if (app.system) "System app" else "User app", TEXT),
        MetaItem("Installer", app.installer, if (app.installer == "Unknown source") RD else TEXT),
        MetaItem("Installed", app.installed, TEXT),
        MetaItem("Target SDK", "API ${app.target}", if (app.target < 29) AM else TEXT),
        MetaItem("Size", app.size, TEXT)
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
        content.add(gridRow, MP, WC, top = if (i == 0) 0 else dp(10))
        i += 2
    }
}

private fun detailPerms(ui: Ui, app: AppInfo, content: LinearLayout) = with(ui) {
    app.perms.forEachIndexed { i, p ->
        val color = RiskEngine.permColor(p)
        val rowV = row().apply {
            gravity = Gravity.CENTER_VERTICAL
            background = rounded(CARD_ALT, 13, BORDER_FAINT, 1)
        }
        rowV.pad(13, 13, 13, 13)
        rowV.addView(View(ctx).apply { background = rounded(color, 2) }, LinearLayout.LayoutParams(dp(8), dp(8)))
        val mid = col()
        mid.addView(text(p, 14, roboto(500), TEXT))
        mid.addView(text(SampleData.PERM_DESC[p] ?: "", 11, roboto(400), MUTED), LinearLayout.LayoutParams(MP, WC).apply { topMargin = dp(1) })
        rowV.add(mid, 0, WC, weight = 1f, left = dp(12))
        rowV.addView(text(RiskEngine.permLevel(p), 10, jb(500), color, upper = true).apply {
            background = rounded(alpha(color, 0.13f), 6); setPadding(dp(8), dp(3), dp(8), dp(3))
        })
        content.add(rowV, MP, WC, top = if (i == 0) 0 else dp(8))
    }
}

private fun detailServices(ui: Ui, app: AppInfo, content: LinearLayout) = with(ui) {
    if (app.services.isEmpty()) {
        content.addView(text("No declared services.", 13, roboto(400), MUTED))
        return@with
    }
    app.services.forEachIndexed { i, s ->
        val card = col().apply { background = rounded(CARD_ALT, 14, if (s.flag) alpha(RD, 0.28f) else BORDER_FAINT, 1) }
        card.pad(14, 14, 14, 14)
        val top = row()
        top.add(text(s.name, 13, jb(500), TEXT), weight = 1f)
        val exported = s.exported
        top.addView(text(if (exported) "exported" else "not exported", 10, roboto(500), if (exported) RD else GR, upper = false).apply {
            background = rounded(if (exported) alpha(RD, 0.16f) else alpha(GR, 0.12f), 6); setPadding(dp(8), dp(2), dp(8), dp(2))
        })
        card.addView(top, LinearLayout.LayoutParams(MP, WC))
        card.add(labeled("Type · ", s.type, SUBTLE), MP, WC, top = dp(6))
        val permColor = if (s.perms.any { SampleData.DANGEROUS.contains(it) || SampleData.SPECIAL.contains(it) }) RD else SUBTLE
        card.add(labeled("Requires · ", s.perms.joinToString(" + "), permColor), MP, WC, top = dp(3))
        if (s.flag) {
            card.add(text("⚠ Unusual combination for this app category", 11, roboto(500), RD).apply {
                background = rounded(alpha(RD, 0.10f), 8); setPadding(dp(10), dp(8), dp(10), dp(8))
            }, MP, WC, top = dp(9))
        }
        content.add(card, MP, WC, top = if (i == 0) 0 else dp(10))
    }
}

/** A pill button used for remediation actions. */
private fun actionButton(ui: Ui, label: String, bg: Int, textColor: Int, border: Int, tap: () -> Unit): LinearLayout =
    with(ui) {
        val b = row().apply {
            gravity = Gravity.CENTER
            background = rounded(bg, 12, border, 1)
            setPadding(dp(14), dp(12), dp(14), dp(12))
            onTap(tap)
        }
        b.addView(text(label, 14, sg(600), textColor))
        b
    }

/** "label + value" where the label is muted and the value coloured. */
private fun Ui.labeled(label: String, value: String, valueColor: Int): View {
    val sb = android.text.SpannableStringBuilder()
    sb.append(label)
    val start = sb.length
    sb.append(value)
    sb.setSpan(android.text.style.ForegroundColorSpan(valueColor), start, sb.length, android.text.Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
    return text(sb, 12, roboto(400), MUTED)
}

private fun detailSignature(ui: Ui, app: AppInfo, content: LinearLayout) = with(ui) {
    val sig = app.sig
    val sha = app.sha256
    val pillText = 0xFF07121A.toInt()

    if (sig == null) {
        // "No match" is only true if we actually hashed the file. Reporting a
        // failed or never-run scan as a clean result is the worst thing an
        // antivirus can say, so each state gets its own verdict.
        val (verdict, colour, detail) = when (app.scanState) {
            ScanState.CLEAN -> Triple(
                "No match", GR,
                "File hash did not match any definition in the local signature database."
            )
            ScanState.FAILED -> Triple(
                "Scan failed", AM,
                "This app's APK could not be read, so it was never hashed. " +
                    "It has NOT been checked — this is not a clean result."
            )
            else -> Triple(
                "Not scanned", FAINT,
                "This app has not been checked yet. Run a full scan from the Scan tab."
            )
        }
        val card = col().apply { background = rounded(CARD_ALT, 16, alpha(colour, 0.27f), 1) }
        card.pad(18, 18, 18, 18)
        val head = row()
        head.add(text("Signature scan", 12, roboto(400), MUTED), weight = 1f)
        head.addView(text(verdict, 16, sg(700), colour))
        card.addView(head, LinearLayout.LayoutParams(MP, WC))
        card.add(text(detail, 12, roboto(400), SUBTLE, lineHeightMul = 1.45f), MP, WC, top = dp(10))
        content.addView(card, LinearLayout.LayoutParams(MP, WC))
    } else {
        val c = RiskEngine.severityColor(sig.severity)
        val card = col().apply { background = rounded(CARD_ALT, 16, alpha(c, 0.27f), 1) }
        card.pad(18, 18, 18, 18)
        val head = row()
        head.add(text("Signature match", 12, roboto(400), MUTED), weight = 1f)
        head.addView(text(sig.severity, 12, roboto(600), pillText, upper = true).apply {
            background = rounded(c, 8); setPadding(dp(11), dp(4), dp(11), dp(4))
        })
        card.addView(head, LinearLayout.LayoutParams(MP, WC))
        card.add(text(sig.name, 18, sg(700), TEXT), MP, WC, top = dp(10))
        card.add(labeled("Category · ", sig.category, c), MP, WC, top = dp(6))
        card.add(labeled("Matched on · ", sig.matchedHashType.uppercase(), SUBTLE), MP, WC, top = dp(3))
        content.addView(card, LinearLayout.LayoutParams(MP, WC))
    }

    content.add(
        text(
            if (sha != null) "SHA-256 · $sha" else "SHA-256 not computed yet — run a full scan.",
            11, jb(400), FAINT
        ), MP, WC, top = dp(12)
    )
    content.add(
        text(
            "Checked against local signature database v${SignatureDb.version} · ${SignatureDb.entries.size} definitions.",
            11, roboto(400), MUTED, lineHeightMul = 1.4f
        ), MP, WC, top = dp(8), bottom = dp(8)
    )
}

private fun detailBehavior(ui: Ui, app: AppInfo, content: LinearLayout) = with(ui) {
    val analysis = app.analysisVerdict
    if (analysis != null) {
        content.add(
            text(
                "${app.scanDepth?.name ?: "UNKNOWN"} analysis - ${analysis.verdict.name.replace('_', ' ')} - ${analysis.score}/100",
                12, roboto(600), if (analysis.verdict == Verdict.CLEAN) GR else AM
            ),
            MP, WC, bottom = dp(8)
        )
        analysis.reasons.forEachIndexed { index, reason ->
            val reasonView = text(reason, 12, roboto(400), SUBTLE, lineHeightMul = 1.4f).apply {
                background = rounded(CARD_ALT, 10, BORDER_FAINT, 1)
                setPadding(dp(12), dp(10), dp(12), dp(10))
            }
            content.add(reasonView, MP, WC, top = if (index == 0) 0 else dp(6))
        }

        // ---- ML zero-day second opinion (shown when the model scored) ----
        val ml = analysis.ml
        if (ml != null && ml.scored) {
            content.add(sectionLabel("ML zero-day model"), MP, WC, top = dp(16), bottom = dp(10))
            val pct = (ml.probability * 100).toInt()
            val c = if (pct >= 85) RD else if (pct >= 30) AM else GR
            val card = col().apply { background = rounded(CARD_ALT, 12, BORDER_FAINT, 1) }
            card.pad(14, 13, 14, 13)
            val head = row().apply { gravity = Gravity.CENTER_VERTICAL }
            head.add(text("Malicious probability", 13, roboto(500), TEXT), weight = 1f)
            head.addView(text("$pct%", 15, jb(700), c))
            card.add(head, MP, WC, bottom = dp(9))
            card.addView(progressBar(pct, c, 6))
            if (ml.topFactors.isNotEmpty()) {
                card.add(text("Top factors: ${ml.topFactors.joinToString(", ")}", 11, roboto(400), MUTED, lineHeightMul = 1.4f), MP, WC, top = dp(9))
            }
            card.add(text("A logistic model over the whole evidence picture. It can raise a clean verdict, never lower one.", 10, roboto(400), FAINT, lineHeightMul = 1.4f), MP, WC, top = dp(7))
            content.add(card, MP, WC)
        }

        // ---- third-party reputation (VirusTotal via the backend) ----
        val rep = analysis.reputation
        if (rep != null && rep.checked) {
            content.add(sectionLabel("Cloud reputation"), MP, WC, top = dp(16), bottom = dp(10))
            val total = rep.malicious + rep.suspicious + rep.harmless + rep.undetected
            val c = if (rep.malicious >= 5) RD else if (rep.malicious >= 1) AM else GR
            val card = col().apply { background = rounded(CARD_ALT, 12, alpha(c, 0.22f), 1) }
            card.pad(14, 13, 14, 13)
            val head = row().apply { gravity = Gravity.CENTER_VERTICAL }
            head.add(text("VirusTotal engines", 13, roboto(500), TEXT), weight = 1f)
            head.addView(text("${rep.malicious} / $total flagged", 14, jb(600), c))
            card.addView(head, LinearLayout.LayoutParams(MP, WC))
            card.add(text("${rep.malicious} malicious · ${rep.suspicious} suspicious · ${rep.harmless} clean", 11, roboto(400), MUTED), MP, WC, top = dp(6))
            if (rep.flaggedIndicators.isNotEmpty()) {
                card.add(text("Flagged network indicators:", 11, roboto(500), RD), MP, WC, top = dp(8))
                card.add(text(rep.flaggedIndicators.joinToString("\n") { "· $it" }, 10, jb(400), FAINT, lineHeightMul = 1.35f), MP, WC, top = dp(3))
            }
            content.add(card, MP, WC)
        }

        content.add(sectionLabel("Manifest risk indicators"), MP, WC, top = dp(16), bottom = dp(10))
    }
    if (app.sig != null) {
        // The weights below are heuristics about how an app might behave. This
        // app's hash matched a known threat, which is a fact about what it is,
        // so the score is 100 outright and the points are shown for context only.
        content.add(
            text(
                "Signature match — risk is 100 regardless of the indicators below. " +
                    "A confirmed detection overrides behaviour scoring.",
                12, roboto(500), RD, lineHeightMul = 1.45f
            ).apply {
                background = rounded(alpha(RD, 0.10f), 8)
                setPadding(dp(12), dp(10), dp(12), dp(10))
            },
            MP, WC, bottom = dp(12)
        )
    }
    content.add(text("Weighted indicators contributing to the risk score. Base score is 3.", 12, roboto(400), MUTED, lineHeightMul = 1.5f), MP, WC, bottom = dp(12))
    SampleData.WEIGHTS.forEachIndexed { i, w ->
        val on = w.test(app)
        val rowV = row().apply {
            gravity = Gravity.CENTER_VERTICAL
            background = rounded(if (on) BEHAVIOR_ON else CARD_ALT, 12, if (on) alpha(RD, 0.25f) else BORDER_FAINT, 1)
            alpha = if (on) 1f else 0.5f
        }
        rowV.pad(13, 13, 13, 13)
        val mark = text(if (on) "!" else "✓", 12, sg(700), if (on) RD else GR).apply {
            gravity = Gravity.CENTER
            background = rounded(if (on) alpha(RD, 0.16f) else alpha(GR, 0.12f), 6)
        }
        rowV.addView(mark, LinearLayout.LayoutParams(dp(20), dp(20)))
        rowV.add(text(w.label, 13, roboto(500), if (on) TEXT else MUTED), 0, WC, weight = 1f, left = dp(12))
        rowV.addView(text(if (on) "+${w.pts}" else "0", 13, jb(600), if (on) RD else FAINT))
        content.add(rowV, MP, WC, top = if (i == 0) 0 else dp(8))
    }
}
