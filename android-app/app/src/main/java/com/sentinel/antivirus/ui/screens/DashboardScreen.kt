package com.sentinel.antivirus.ui.screens

import android.text.format.DateUtils
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import com.sentinel.antivirus.R
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.data.ProtectionLog
import com.sentinel.antivirus.data.RiskEngine
import com.sentinel.antivirus.data.SignatureDb
import com.sentinel.antivirus.ui.Nav
import com.sentinel.antivirus.ui.Screen

private data class ActivityItem(val title: String, val time: String, val color: Int, val tag: String)

fun dashboardScreen(ui: Ui, nav: Nav): View = with(ui) {
    val comp = RiskEngine.computed()
    val highRisk = RiskEngine.highRisk(comp).size
    val accessCount = RiskEngine.accessibilityApps(comp).size
    val fgCount = RiskEngine.foregroundApps(comp).size
    val sigCount = RiskEngine.matchedApps(comp).size
    val health = RiskEngine.healthScore(comp)
    val needsReview = comp.count { it.score in 30 until RiskEngine.threshold }

    val root = col()
    root.pad(18, 14, 18, 90)

    // ---- header ----
    val header = row().apply { gravity = Gravity.CENTER_VERTICAL }
    val titleCol = col()
    titleCol.addView(text("Device protection", 12, roboto(500), MUTED, letterSpacing = 0.025f))
    titleCol.addView(text("Sentinel", 24, sg(700), TEXT).apply {
        (layoutParams as? LinearLayout.LayoutParams)?.topMargin = dp(2)
    })
    header.add(titleCol, weight = 1f)
    val settingsBtn = LinearLayout(ctx).apply {
        gravity = Gravity.CENTER
        background = rounded(CARD, 12, BORDER, 1)
        onTap { nav.go(Screen.Settings) }
    }
    settingsBtn.addView(icon(R.drawable.ic_nav_shield, 18, MUTED))
    header.add(settingsBtn, dp(40), dp(40))
    root.add(header, MP, WC, top = dp(6), bottom = dp(18))

    // ---- hero (colour + copy reflect the real device state) ----
    val heroColor = when {
        comp.isEmpty() -> CY
        highRisk > 0 -> RD
        needsReview > 0 -> AM
        else -> GR
    }
    val heroTitle = when {
        comp.isEmpty() -> "Scanning device…"
        highRisk > 0 -> "$highRisk threat${if (highRisk == 1) "" else "s"} need attention"
        needsReview > 0 -> "$needsReview app${if (needsReview == 1) "" else "s"} to review"
        else -> "Device is protected"
    }
    val heroSub = when {
        comp.isEmpty() -> "Reading your installed apps…"
        highRisk > 0 -> "Behavior engine flagged high-risk apps. Review and remove them."
        needsReview > 0 -> "Some apps request sensitive permissions. Check what they can access."
        else -> "No high-risk apps among ${comp.size} installed."
    }
    val hero = col().apply {
        background = radialCard(heroColor, 0.13f, 22, alpha(heroColor, 0.27f))
    }
    hero.pad(22, 22, 22, 22)
    val heroRow = row()
    heroRow.addView(ring(88, 8, health.toFloat(), heroColor, health.toString(), 26, "HEALTH", 9))
    val heroText = col()
    heroText.addView(text(heroTitle, 17, sg(600), TEXT))
    heroText.addView(
        text(heroSub, 13, roboto(400), MUTED, lineHeightMul = 1.4f),
        LinearLayout.LayoutParams(MP, WC).apply { topMargin = dp(4) }
    )
    heroRow.add(heroText, 0, WC, weight = 1f, left = dp(18))
    hero.addView(heroRow, LinearLayout.LayoutParams(MP, WC))

    val scanBtn = row().apply {
        gravity = Gravity.CENTER
        background = rounded(CY, 14)
        onTap { nav.reset(Screen.Scan) }
    }
    scanBtn.addView(icon(R.drawable.ic_search_sm, 16, ON_CY))
    scanBtn.addView(text("Run full scan", 15, sg(600), ON_CY).apply {
        (layoutParams as? LinearLayout.LayoutParams)?.leftMargin = dp(8)
    }, LinearLayout.LayoutParams(WC, WC).apply { leftMargin = dp(8) })
    hero.add(scanBtn, MP, dp(46), top = dp(18))
    root.add(hero, MP, WC)

    // ---- stat grid ----
    fun statTile(value: String, valueColor: Int, label: String, labelColor: Int, border: Int, tap: () -> Unit): LinearLayout {
        val tile = col().apply {
            background = rounded(CARD, 18, border, 1)
            onTap(tap)
        }
        tile.pad(15, 15, 15, 15)
        tile.addView(text(value, 28, sg(700), valueColor))
        tile.addView(text(label, 12, roboto(500), labelColor).apply {
            (layoutParams as? LinearLayout.LayoutParams)?.topMargin = dp(2)
        }, LinearLayout.LayoutParams(WC, WC).apply { topMargin = dp(2) })
        return tile
    }

    val gridRow1 = row()
    gridRow1.add(statTile(highRisk.toString(), RD, "High-risk apps", SUBTLE, alpha(RD, 0.28f)) { nav.setFilter("highrisk") }, 0, WC, weight = 1f, right = dp(6))
    gridRow1.add(statTile(accessCount.toString(), AM, "Accessibility apps", SUBTLE, alpha(AM, 0.26f)) { nav.go(Screen.Accessibility) }, 0, WC, weight = 1f, left = dp(6))
    root.add(gridRow1, MP, WC, top = dp(14))

    val gridRow2 = row()
    gridRow2.add(statTile(fgCount.toString(), TEXT, "Foreground services", MUTED, BORDER) { nav.go(Screen.Foreground) }, 0, WC, weight = 1f, right = dp(6))
    gridRow2.add(statTile(sigCount.toString(), PU, "Signature matches", MUTED, BORDER) { nav.setFilter("sig") }, 0, WC, weight = 1f, left = dp(6))
    root.add(gridRow2, MP, WC, top = dp(12))

    // ---- signature database status (tap to sync from the backend) ----
    val synced = SignatureDb.source == "synced"
    val dbRow = row().apply {
        gravity = Gravity.CENTER_VERTICAL
        background = rounded(CARD, 14, BORDER_FAINT, 1)
        onTap { nav.syncSignatures() }
    }
    dbRow.pad(14, 12, 14, 12)
    dbRow.addView(View(ctx).apply { background = circle(if (synced) CY else GR) }, LinearLayout.LayoutParams(dp(8), dp(8)))
    val dbMid = col()
    dbMid.addView(text("Signature database", 13, roboto(500), TEXT))
    dbMid.addView(text("v${SignatureDb.version} · ${SignatureDb.entries.size} definitions · tap to sync", 11, roboto(400), MUTED).apply { }, LinearLayout.LayoutParams(WC, WC).apply { topMargin = dp(1) })
    dbRow.add(dbMid, 0, WC, weight = 1f, left = dp(12))
    dbRow.addView(text(if (synced) "SYNCED" else "BUNDLED", 10, jb(600), if (synced) CY else GR).apply {
        background = rounded(alpha(if (synced) CY else GR, 0.14f), 6); setPadding(dp(8), dp(4), dp(8), dp(4))
    })
    root.add(dbRow, MP, WC, top = dp(12))

    // ---- permission analyzer ----
    val permCard = col().apply {
        background = rounded(CARD, 18, BORDER, 1)
        onTap { nav.go(Screen.Permissions) }
    }
    permCard.pad(16, 16, 16, 16)
    val permHeader = row()
    permHeader.add(text("Permission analyzer", 14, sg(600), TEXT), weight = 1f)
    permHeader.addView(text("View all ›", 12, roboto(500), CY))
    permCard.addView(permHeader, LinearLayout.LayoutParams(MP, WC))
    val permRow = row().apply { gravity = Gravity.CENTER }
    // The three permissions most requested across installed apps — computed, not fixed.
    val topPerms = RiskEngine.permCounts(comp).take(3)
    if (topPerms.isEmpty()) {
        permRow.add(text("No permission data yet", 12, roboto(400), MUTED).apply { gravity = Gravity.CENTER }, 0, WC, weight = 1f)
    } else {
        topPerms.forEach { (name, cnt) ->
            val item = col().apply { gravity = Gravity.CENTER }
            item.addView(text(cnt.toString(), 20, sg(700), RiskEngine.permColor(name)).apply { gravity = Gravity.CENTER })
            item.addView(text(name, 11, roboto(400), MUTED).apply { gravity = Gravity.CENTER }, LinearLayout.LayoutParams(WC, WC).apply { topMargin = dp(2) })
            permRow.add(item, 0, WC, weight = 1f)
        }
    }
    permCard.add(permRow, MP, WC, top = dp(14))
    root.add(permCard, MP, WC, top = dp(14))

    // ---- recent activity ----
    root.add(sectionLabel("Recent activity"), MP, WC, top = dp(20))

    val activityList = col()
    // Real events from the protection log. This list used to be hard-coded, so
    // every device claimed the same scan and detections had happened — an
    // antivirus must never invent history the user might act on.
    val acts = ProtectionLog.events().map { e ->
        ActivityItem(
            e.title,
            DateUtils.getRelativeTimeSpanString(
                e.at, System.currentTimeMillis(), DateUtils.MINUTE_IN_MILLIS
            ).toString(),
            if (e.danger) RD else GR,
            if (e.danger) "THREAT" else "CLEAN"
        )
    }.ifEmpty {
        listOf(ActivityItem("No activity yet", "Install an app or run a scan", FAINT, "—"))
    }
    acts.forEachIndexed { i, a ->
        val rowItem = row().apply {
            gravity = Gravity.CENTER_VERTICAL
            background = rounded(CARD_ALT, 14, BORDER_FAINT, 1)
        }
        rowItem.pad(14, 12, 14, 12)
        rowItem.addView(View(ctx).apply { background = circle(a.color) }, LinearLayout.LayoutParams(dp(8), dp(8)))
        val mid = col()
        mid.addView(text(a.title, 13, roboto(500), TEXT))
        mid.addView(text(a.time, 11, roboto(400), MUTED).apply { }, LinearLayout.LayoutParams(WC, WC).apply { topMargin = dp(1) })
        rowItem.add(mid, 0, WC, weight = 1f, left = dp(12))
        rowItem.addView(text(a.tag, 11, jb(500), a.color))
        activityList.add(rowItem, MP, WC, top = if (i == 0) 0 else dp(8))
    }
    root.add(activityList, MP, WC, top = dp(10))

    scroll(root)
}
