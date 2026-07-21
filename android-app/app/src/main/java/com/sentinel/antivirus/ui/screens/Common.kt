package com.sentinel.antivirus.ui.screens

import android.graphics.Outline
import android.graphics.PorterDuff
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.ViewOutlineProvider
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import com.sentinel.antivirus.core.AppIcons
import com.sentinel.antivirus.core.Ui
import com.sentinel.antivirus.ui.Nav
import com.sentinel.antivirus.ui.Screen

/** A key/value/colour triple for the metadata grids. */
data class MetaItem(val k: String, val v: String, val c: Int)

/**
 * The app's real launcher icon, clipped to the rounded-square design. Falls back
 * to the coloured first-letter tile ([Ui.appIcon]) for packages whose icon can't
 * be loaded (sample data, or an app that isn't really installed).
 */
fun Ui.appLogo(pkg: String, letter: String, bgColor: Int, sizeDp: Number, radiusDp: Number, fontSp: Number): View {
    val drawable = AppIcons.load(ctx, pkg) ?: return appIcon(letter, bgColor, sizeDp, radiusDp, fontSp)
    val radiusPx = dp(radiusDp).toFloat()
    return ImageView(ctx).apply {
        setImageDrawable(drawable)
        scaleType = ImageView.ScaleType.FIT_CENTER
        background = rounded(CARD_ALT, radiusDp)          // shows behind transparent icons
        clipToOutline = true
        outlineProvider = object : ViewOutlineProvider() {
            override fun getOutline(v: View, outline: Outline) {
                outline.setRoundRect(0, 0, v.width, v.height, radiusPx)
            }
        }
        layoutParams = ViewGroup.LayoutParams(dp(sizeDp), dp(sizeDp))
    }
}

/** iOS-style on/off switch. Caller attaches the click listener and sizes it 52x30. */
fun Ui.toggleSwitch(on: Boolean, onColor: Int = GR): FrameLayout {
    val track = FrameLayout(ctx).apply {
        background = pill(if (on) onColor else alpha(0xFF949AA8.toInt(), 0.3f))
        isClickable = true
        isFocusable = true
        isSelected = on
        contentDescription = if (on) "On" else "Off"
    }
    val knob = View(ctx).apply { background = circle(0xFFFFFFFF.toInt()) }
    track.addView(knob, FrameLayout.LayoutParams(dp(24), dp(24)).apply {
        topMargin = dp(3)
        leftMargin = if (on) dp(25) else dp(3)
    })
    return track
}

/** A tinted icon of the given size. */
fun Ui.icon(res: Int, sizeDp: Number, tint: Int): ImageView = ImageView(ctx).apply {
    setImageResource(res)
    setColorFilter(tint, PorterDuff.Mode.SRC_IN)
    layoutParams = LinearLayout.LayoutParams(dp(sizeDp), dp(sizeDp))
}

/** Back arrow inside a rounded card square. */
fun Ui.backButton(nav: Nav): View {
    val box = LinearLayout(ctx).apply {
        gravity = Gravity.CENTER
        background = rounded(CARD, 11, BORDER, 1)
        isClickable = true
        setOnClickListener { nav.back() }
    }
    box.addView(icon(com.sentinel.antivirus.R.drawable.ic_back, 18, TEXT))
    box.layoutParams = LinearLayout.LayoutParams(dp(38), dp(38))
    return box
}

/** Header row: back button + title (used by drill-down screens). */
fun Ui.backHeader(nav: Nav, title: String, titleSp: Number = 20, titleColor: Int = TEXT): LinearLayout {
    val rowV = row()
    rowV.addView(backButton(nav))
    val t = text(title, titleSp, sg(700), titleColor)
    rowV.addView(t, LinearLayout.LayoutParams(WC, WC).apply { leftMargin = dp(12) })
    return rowV
}

/** Uppercase muted section heading. */
fun Ui.sectionLabel(str: String): View =
    text(str, 13, sg(600), MUTED, letterSpacing = 0.03f, upper = true)

/** Small key/value tile used in overview + APK metadata grids. */
fun Ui.metaTile(label: String, value: String, valueColor: Int): LinearLayout {
    val tile = LinearLayout(ctx).apply {
        orientation = LinearLayout.VERTICAL
        background = rounded(CARD_ALT, 13, BORDER_FAINT, 1)
        setPadding(dp(12), dp(12), dp(12), dp(12))
    }
    tile.addView(text(label, 11, roboto(400), MUTED))
    tile.addView(text(value, 13, roboto(500), valueColor), LinearLayout.LayoutParams(WC, WC).apply { topMargin = dp(3) })
    return tile
}

/** Dispatch a [Screen] to its builder. */
fun buildScreen(ui: Ui, nav: Nav, screen: Screen): View = when (screen) {
    is Screen.Dashboard -> dashboardScreen(ui, nav)
    is Screen.Apps -> appsScreen(ui, nav, screen.filter)
    is Screen.Detail -> detailScreen(ui, nav, screen.appId, screen.tab)
    is Screen.Permissions -> permissionsScreen(ui, nav)
    is Screen.PermissionApps -> permissionAppsScreen(ui, nav, screen.perm)
    is Screen.Accessibility -> accessibilityScreen(ui, nav)
    is Screen.Foreground -> foregroundScreen(ui, nav)
    is Screen.Scan -> scanScreen(ui, nav)
    is Screen.Apk -> apkScreen(ui, nav)
    is Screen.Storage -> storageScreen(ui, nav)
    is Screen.Protection -> protectionScreen(ui, nav)
    is Screen.Quarantine -> quarantineScreen(ui, nav)
    is Screen.Settings -> settingsScreen(ui, nav)
    is Screen.Lock -> lockScreen(ui, nav, screen.mode)
}
