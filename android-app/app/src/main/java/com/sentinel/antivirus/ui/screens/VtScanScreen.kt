package com.sentinel.antivirus.ui.screens

import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.TextView
import com.sentinel.antivirus.core.HashUtil
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.data.InstalledApp
import com.sentinel.antivirus.data.InstalledApps
import com.sentinel.antivirus.data.VtCache
import com.sentinel.antivirus.network.VirusTotal
import com.sentinel.antivirus.network.VtResult
import com.sentinel.antivirus.ui.Nav
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

private class VtRow(val app: InstalledApp, val hashLabel: TextView, val chip: TextView)

private val ICON_PALETTE = listOf(
    0xFF1D4ED8, 0xFF7C3AED, 0xFF0891B2, 0xFF15803D, 0xFFB45309, 0xFFBE123C, 0xFF334155
)

fun vtScanScreen(ui: Ui, nav: Nav): View = with(ui) {
    val root = col()
    root.pad(18, 14, 18, 90)
    root.add(backHeader(nav, "VirusTotal scan", 20), MP, WC, bottom = dp(10))

    root.add(
        text(
            "A SHA-256 signature is computed for every installed app. Tap an app to check its signature against 70+ antivirus engines.",
            13, roboto(400), MUTED, lineHeightMul = 1.5f
        ), MP, WC, bottom = dp(12)
    )

    if (!VirusTotal.hasKey) {
        root.add(text("⚠ No VirusTotal API key configured (set VIRUSTOTAL_API_KEY in local.properties).", 12, roboto(500), RD).apply {
            background = rounded(alpha(RD, 0.1f), 10); setPadding(dp(12), dp(10), dp(12), dp(10))
        }, MP, WC, bottom = dp(12))
    }

    // header row: count + scan-all
    val headerRow = row()
    val countLabel = text("Loading installed apps…", 12, jb(500), SUBTLE)
    headerRow.add(countLabel, weight = 1f)
    val scanAll = text("Check all", 12, sg(600), ON_CY).apply {
        background = rounded(CY, 10); setPadding(dp(12), dp(7), dp(12), dp(7)); visibility = View.GONE
    }
    headerRow.addView(scanAll)
    root.add(headerRow, MP, WC, bottom = dp(12))

    val listCol = col()
    root.addView(listCol, LinearLayout.LayoutParams(MP, WC))

    val rows = mutableListOf<VtRow>()

    fun colorFor(pkg: String): Int {
        val n = ICON_PALETTE.size
        val idx = ((pkg.hashCode() % n) + n) % n
        return ICON_PALETTE[idx].toInt()
    }

    fun setChip(chip: TextView, label: String, color: Int) {
        chip.text = label
        chip.setTextColor(color)
        chip.background = rounded(alpha(color, 0.16f), 7)
        chip.setPadding(dp(9), dp(5), dp(9), dp(5))
    }

    fun renderResult(chip: TextView, res: VtResult) {
        when (res) {
            is VtResult.Report -> {
                val color = if (res.malicious > 0) RD else if (res.suspicious > 0) AM else GR
                val flagged = res.malicious + res.suspicious
                setChip(chip, "$flagged/${res.total}", color)
            }
            is VtResult.NotFound -> setChip(chip, "UNKNOWN", FAINT)
            is VtResult.Error -> setChip(chip, if (res.message.contains("Rate", true)) "RATE LIMIT" else "ERROR", AM)
        }
    }

    // scan a single app: ensure signature, then query VirusTotal
    fun scanOne(vtRow: VtRow) {
        nav.launch {
            setChip(vtRow.chip, "…", MUTED)
            val hash = VtCache.hashes[vtRow.app.pkg]
                ?: withContext(Dispatchers.IO) { HashUtil.sha256OfFile(vtRow.app.sourceDir) }
                    ?.also { VtCache.hashes[vtRow.app.pkg] = it }
            if (hash == null) {
                setChip(vtRow.chip, "NO READ", FAINT)
                return@launch
            }
            vtRow.hashLabel.text = "SHA-256 ${hash.take(16)}…"
            val res = VirusTotal.fileReport(hash)
            VtCache.results[vtRow.app.pkg] = res
            renderResult(vtRow.chip, res)
        }
    }

    // build rows once the list is loaded off the main thread
    nav.launch {
        val apps = withContext(Dispatchers.IO) { InstalledApps.list(ui.ctx) }
        countLabel.text = "${apps.size} apps · signatures computed"
        scanAll.visibility = View.VISIBLE

        apps.forEach { app ->
            val rowV = row().apply {
                gravity = Gravity.CENTER_VERTICAL
                background = rounded(CARD, 16, BORDER, 1)
            }
            rowV.pad(13, 12, 13, 12)
            rowV.addView(appIcon(app.letter, colorFor(app.pkg), 44, 13, 18))
            val mid = col()
            mid.addView(text(app.name, 15, sg(600), TEXT).apply {
                isSingleLine = true; ellipsize = android.text.TextUtils.TruncateAt.END
            })
            mid.addView(text(app.pkg, 12, jb(400), MUTED).apply {
                isSingleLine = true; ellipsize = android.text.TextUtils.TruncateAt.END
            }, LinearLayout.LayoutParams(MP, WC).apply { topMargin = dp(2) })
            val hashLabel = text("computing signature…", 10, jb(400), FAINT).apply {
                isSingleLine = true; ellipsize = android.text.TextUtils.TruncateAt.END
            }
            mid.addView(hashLabel, LinearLayout.LayoutParams(MP, WC).apply { topMargin = dp(3) })

            val chip = text("TAP", 10, jb(600), CY)
            setChip(chip, "TAP", CY)

            val vtRow = VtRow(app, hashLabel, chip)
            rowV.add(mid, 0, WC, weight = 1f, left = dp(13), right = dp(11))
            rowV.addView(chip)
            rowV.onTap { scanOne(vtRow) }

            // restore cached result if we already scanned this app before
            VtCache.results[app.pkg]?.let { renderResult(chip, it) }
            VtCache.hashes[app.pkg]?.let { hashLabel.text = "SHA-256 ${it.take(16)}…" }

            rows.add(vtRow)
            listCol.add(rowV, MP, WC, top = if (rows.size == 1) 0 else dp(9))
        }

        // compute signatures for every app in the background
        withContext(Dispatchers.IO) {
            for (vtRow in rows) {
                if (VtCache.hashes.containsKey(vtRow.app.pkg)) continue
                val h = HashUtil.sha256OfFile(vtRow.app.sourceDir)
                if (h != null) VtCache.hashes[vtRow.app.pkg] = h
                withContext(Dispatchers.Main) {
                    vtRow.hashLabel.text = h?.let { "SHA-256 ${it.take(16)}…" } ?: "signature unavailable"
                }
            }
        }
    }

    // "Check all": sequentially query VirusTotal, spaced to respect the free rate limit
    scanAll.onTap {
        nav.launch {
            for (vtRow in rows) {
                if (VtCache.results[vtRow.app.pkg] is VtResult.Report) continue
                scanOne(vtRow)
                delay(16000) // ~4 requests/minute
            }
        }
    }

    scroll(root)
}
