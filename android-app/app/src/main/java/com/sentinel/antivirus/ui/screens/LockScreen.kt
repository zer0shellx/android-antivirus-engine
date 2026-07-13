package com.sentinel.antivirus.ui.screens

import android.animation.ObjectAnimator
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.View
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import com.sentinel.antivirus.R
import com.sentinel.antivirus.core.Prefs
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.ui.Nav

/**
 * Passcode lock. In "setup" mode it creates/confirms a 4-digit passcode. In
 * "disable" mode it gates turning real-time protection off — verifying the
 * existing passcode, or creating one first if none is set.
 */
fun lockScreen(ui: Ui, nav: Nav, mode: String): View = with(ui) {
    val setup = mode == "setup"
    val creating = setup || !nav.hasPasscode()

    var firstEntry: String? = null
    val entered = StringBuilder()
    val dots = mutableListOf<View>()

    val root = col().apply { setBackgroundColor(BG) }
    root.pad(18, 14, 18, 24)

    // back / cancel
    val topRow = row()
    topRow.addView(backButton(nav))
    root.addView(topRow, LinearLayout.LayoutParams(MP, WC))

    val center = col().apply { gravity = Gravity.CENTER_HORIZONTAL }

    // lock badge
    val badge = FrameLayout(ctx).apply { background = circle(alpha(CY, 0.12f)) }
    badge.addView(icon(R.drawable.ic_lock, 30, CY), FrameLayout.LayoutParams(dp(30), dp(30), Gravity.CENTER))
    center.add(badge, dp(72), dp(72), top = dp(28))

    val title = text(if (creating) "Create a passcode" else "Enter passcode", 22, sg(700), TEXT).apply {
        gravity = Gravity.CENTER
    }
    center.add(title, WC, WC, top = dp(18))

    val subtitle = text(
        if (setup) "You'll need this to turn protection off"
        else "Required to turn off real-time protection",
        13, roboto(400), MUTED
    ).apply { gravity = Gravity.CENTER }
    center.add(subtitle, WC, WC, top = dp(6))

    // dots
    val dotsRow = row().apply { gravity = Gravity.CENTER }
    repeat(4) { i ->
        val d = View(ctx)
        dots.add(d)
        dotsRow.add(d, dp(14), dp(14), left = if (i == 0) 0 else dp(9), right = if (i == 3) 0 else dp(9))
    }
    center.add(dotsRow, WC, WC, top = dp(26))

    val error = text("", 12, roboto(500), RD).apply {
        gravity = Gravity.CENTER
        visibility = View.INVISIBLE
    }
    center.add(error, WC, WC, top = dp(12))

    fun refreshDots() {
        dots.forEachIndexed { i, d ->
            d.background = if (i < entered.length) circle(CY)
            else GradientDrawable().apply { shape = GradientDrawable.OVAL; setStroke(dp(2), FAINT) }
        }
    }
    refreshDots()

    fun shake() {
        ObjectAnimator.ofFloat(dotsRow, View.TRANSLATION_X, 0f, dp(10).toFloat(), -dp(10).toFloat(), dp(6).toFloat(), 0f).apply {
            duration = 320; start()
        }
    }

    fun complete() {
        val pin = entered.toString()
        if (creating) {
            if (firstEntry == null) {
                firstEntry = pin
                entered.setLength(0); refreshDots()
                error.visibility = View.INVISIBLE
                title.text = "Confirm passcode"
            } else if (pin == firstEntry) {
                Prefs.setPasscode(pin)
                if (setup) nav.back() else { nav.applyProtection(false); nav.back() }
            } else {
                firstEntry = null
                entered.setLength(0); refreshDots()
                title.text = "Create a passcode"
                error.text = "Passcodes didn't match — try again"
                error.visibility = View.VISIBLE
                shake()
            }
        } else {
            if (Prefs.checkPasscode(pin)) {
                nav.applyProtection(false); nav.back()
            } else {
                entered.setLength(0); refreshDots()
                error.text = "Incorrect passcode"
                error.visibility = View.VISIBLE
                shake()
            }
        }
    }

    fun press(digit: String) {
        if (entered.length >= 4) return
        entered.append(digit)
        refreshDots()
        if (entered.length == 4) dotsRow.postDelayed({ complete() }, 130)
    }

    fun backspace() {
        if (entered.isNotEmpty()) {
            entered.setLength(entered.length - 1)
            refreshDots()
        }
    }

    // keypad
    fun keyButton(label: String, backspaceKey: Boolean = false): View {
        if (label.isEmpty() && !backspaceKey) return View(ctx)
        val content = if (backspaceKey) "⌫" else label
        val v = text(content, if (backspaceKey) 22 else 25, sg(600), TEXT).apply {
            gravity = Gravity.CENTER
            background = rounded(if (backspaceKey) android.graphics.Color.TRANSPARENT else CARD, 999, if (backspaceKey) android.graphics.Color.TRANSPARENT else BORDER, 1)
            onTap { if (backspaceKey) backspace() else press(label) }
        }
        return v
    }

    val keypad = col().apply { gravity = Gravity.CENTER_HORIZONTAL }
    val rows = listOf(
        listOf("1", "2", "3"),
        listOf("4", "5", "6"),
        listOf("7", "8", "9"),
        listOf("", "0", "⌫")
    )
    rows.forEachIndexed { ri, keys ->
        val kr = row().apply { gravity = Gravity.CENTER }
        keys.forEachIndexed { ci, k ->
            val isBack = k == "⌫"
            val cell = FrameLayout(ctx)
            cell.addView(keyButton(k, isBack), FrameLayout.LayoutParams(dp(64), dp(64), Gravity.CENTER))
            kr.add(cell, 0, WC, weight = 1f)
        }
        keypad.add(kr, MP, WC, top = if (ri == 0) 0 else dp(12))
    }
    center.add(keypad, MP, WC, top = dp(26))

    root.add(center, MP, WC, top = dp(6))
    scroll(root)
}
