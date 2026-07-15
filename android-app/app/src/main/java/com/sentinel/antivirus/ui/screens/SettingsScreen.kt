package com.sentinel.antivirus.ui.screens

import android.graphics.Typeface
import android.text.InputType
import android.text.format.DateUtils
import android.view.Gravity
import android.view.View
import android.widget.EditText
import android.widget.LinearLayout
import com.sentinel.antivirus.core.Prefs
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.data.Backend
import com.sentinel.antivirus.data.RiskEngine
import com.sentinel.antivirus.data.SignatureDb
import com.sentinel.antivirus.ui.Nav
import com.sentinel.antivirus.ui.Screen

fun settingsScreen(ui: Ui, nav: Nav): View = with(ui) {
    val root = col()
    root.pad(18, 14, 18, 90)
    root.add(backHeader(nav, "Settings", 20), MP, WC, bottom = dp(16))

    // ---- backend URL ----
    root.add(sectionLabel("Cloud backend"), MP, WC, bottom = dp(10))
    val urlCard = col().apply { background = rounded(CARD, 16, BORDER, 1) }
    urlCard.pad(16, 16, 16, 16)
    urlCard.addView(text("Backend URL", 13, sg(600), TEXT))
    urlCard.add(text("Used for signature sync and telemetry. Use your PC's LAN IP for a physical device.", 11, roboto(400), MUTED, lineHeightMul = 1.4f), MP, WC, top = dp(4))

    val urlInput = EditText(ctx).apply {
        setText(Prefs.backendUrl)
        setTextColor(TEXT)
        setHintTextColor(FAINT)
        textSize = 13f
        typeface = Typeface.MONOSPACE
        setBackgroundColor(0)
        inputType = InputType.TYPE_TEXT_VARIATION_URI
        setSingleLine()
    }
    val inputWrap = LinearLayout(ctx).apply {
        background = rounded(CARD_ALT, 10, BORDER_FAINT, 1)
        setPadding(dp(12), dp(4), dp(12), dp(4))
    }
    inputWrap.addView(urlInput, LinearLayout.LayoutParams(MP, WC))
    urlCard.add(inputWrap, MP, WC, top = dp(10))

    val saveBtn = row().apply {
        gravity = Gravity.CENTER
        background = rounded(CY, 12)
        onTap {
            val url = urlInput.text.toString().trim()
            Prefs.backendUrl = url
            // Saving is still allowed — the URL may become valid once the
            // backend has TLS — but say plainly that this one will be refused,
            // rather than letting it surface later as "backend unreachable".
            nav.toast(
                if (Backend.isCleartextBlocked(url))
                    "Saved, but http:// is blocked for this host — use https://"
                else
                    "Backend URL saved"
            )
        }
    }
    saveBtn.addView(text("Save & use", 14, sg(600), ON_CY))
    urlCard.add(saveBtn, MP, dp(42), top = dp(12))
    root.add(urlCard, MP, WC, bottom = dp(8))

    val lastSync = Prefs.lastSignatureSync
    val syncText = if (lastSync == 0L) "Signatures never synced" else
        "Last sync ${DateUtils.getRelativeTimeSpanString(lastSync)}"
    root.add(text("$syncText · DB v${SignatureDb.version} (${SignatureDb.source})", 11, roboto(400), MUTED), MP, WC, bottom = dp(20))

    // ---- risk threshold ----
    root.add(sectionLabel("Detection"), MP, WC, bottom = dp(10))
    val thCard = row().apply { gravity = Gravity.CENTER_VERTICAL; background = rounded(CARD, 16, BORDER, 1) }
    thCard.pad(16, 14, 16, 14)
    val thMid = col()
    thMid.addView(text("High-risk threshold", 14, sg(600), TEXT))
    thMid.addView(text("Score at/above which an app is flagged high-risk", 11, roboto(400), MUTED), LinearLayout.LayoutParams(MP, WC).apply { topMargin = dp(2) })
    thCard.add(thMid, 0, WC, weight = 1f, right = dp(10))

    val valueLabel = text(Prefs.riskThreshold.toString(), 18, sg(700), CY).apply { gravity = Gravity.CENTER }
    fun stepper(sign: String, delta: Int): LinearLayout {
        val s = LinearLayout(ctx).apply {
            gravity = Gravity.CENTER
            background = rounded(CARD_ALT, 10, BORDER, 1)
            onTap {
                Prefs.riskThreshold = Prefs.riskThreshold + delta
                RiskEngine.threshold = Prefs.riskThreshold
                valueLabel.text = Prefs.riskThreshold.toString()
            }
        }
        s.addView(text(sign, 20, sg(700), TEXT))
        return s
    }
    thCard.addView(stepper("−", -5), LinearLayout.LayoutParams(dp(40), dp(40)))
    thCard.addView(valueLabel, LinearLayout.LayoutParams(dp(44), WC))
    thCard.addView(stepper("+", 5), LinearLayout.LayoutParams(dp(40), dp(40)))
    root.add(thCard, MP, WC, bottom = dp(20))

    // ---- vault + device ----
    root.add(sectionLabel("Device"), MP, WC, bottom = dp(10))
    val vaultRow = row().apply {
        gravity = Gravity.CENTER_VERTICAL
        background = rounded(CARD, 15, BORDER, 1)
        onTap { nav.go(Screen.Quarantine) }
    }
    vaultRow.pad(16, 14, 16, 14)
    val vMid = col()
    vMid.addView(text("Quarantine vault", 14, sg(600), TEXT))
    vMid.addView(text("${com.sentinel.antivirus.data.Quarantine.count()} isolated files", 11, roboto(400), MUTED), LinearLayout.LayoutParams(MP, WC).apply { topMargin = dp(2) })
    vaultRow.add(vMid, 0, WC, weight = 1f)
    vaultRow.addView(text("View ›", 12, roboto(500), CY))
    root.add(vaultRow, MP, WC, bottom = dp(10))

    val idCard = col().apply { background = rounded(CARD, 15, BORDER, 1) }
    idCard.pad(16, 14, 16, 14)
    idCard.addView(text("Device ID (anonymous)", 13, sg(600), TEXT))
    idCard.add(text(Prefs.deviceId, 11, jb(400), MUTED), MP, WC, top = dp(4))
    root.add(idCard, MP, WC)

    scroll(root)
}
