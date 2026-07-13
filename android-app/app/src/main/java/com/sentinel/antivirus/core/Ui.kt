package com.sentinel.antivirus.core

import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.core.content.res.ResourcesCompat
import com.sentinel.antivirus.R
import com.sentinel.antivirus.ui.RingView

/**
 * The Sentinel design system expressed as programmatic builders.
 *
 * Colours, radii, fonts and spacing are lifted 1:1 from the reference HTML
 * (px values map directly to dp / sp so proportions are preserved on device).
 */
class Ui(val ctx: Context) {

    // ---- palette -----------------------------------------------------------
    val BG = 0xFF0B1220.toInt()
    val CARD = 0xFF101A2E.toInt()
    val CARD_ALT = 0xFF0F1727.toInt()
    val NAVBAR = 0xFF0C1526.toInt()
    val TEXT = 0xFFE6EDF6.toInt()
    val MUTED = 0xFF8EA0B8.toInt()
    val SUBTLE = 0xFFC3CFDF.toInt()
    val FAINT = 0xFF5F7089.toInt()
    val CY = 0xFF22D3EE.toInt()
    val GR = 0xFF34D399.toInt()
    val AM = 0xFFFBBF24.toInt()
    val RD = 0xFFF87171.toInt()
    val PU = 0xFFC084FC.toInt()
    val ON_CY = 0xFF052029.toInt()
    val BEHAVIOR_ON = 0xFF12101C.toInt()
    val BORDER = 0x24949AA8            // rgba(148,163,184,.14)
    val BORDER_FAINT = 0x1A949AA8      // rgba(148,163,184,.1)
    val TRACK = 0x26949AA8             // rgba(148,163,184,.15)

    /** Overlay a colour at the given alpha (0..1) over the card surface look. */
    fun alpha(color: Int, a: Float): Int {
        val al = (a * 255).toInt().coerceIn(0, 255)
        return (al shl 24) or (color and 0x00FFFFFF)
    }

    // ---- units -------------------------------------------------------------
    private val density = ctx.resources.displayMetrics.density
    val MP = ViewGroup.LayoutParams.MATCH_PARENT
    val WC = ViewGroup.LayoutParams.WRAP_CONTENT

    fun dp(v: Number): Int = (v.toFloat() * density + 0.5f).toInt()

    // ---- typefaces ---------------------------------------------------------
    private val sgReg by lazy { ResourcesCompat.getFont(ctx, R.font.space_grotesk_regular) }
    private val sgMed by lazy { ResourcesCompat.getFont(ctx, R.font.space_grotesk_medium) }
    private val sgBold by lazy { ResourcesCompat.getFont(ctx, R.font.space_grotesk_bold) }
    private val jbReg by lazy { ResourcesCompat.getFont(ctx, R.font.jetbrains_mono_regular) }
    private val jbMed by lazy { ResourcesCompat.getFont(ctx, R.font.jetbrains_mono_medium) }
    private val jbBold by lazy { ResourcesCompat.getFont(ctx, R.font.jetbrains_mono_bold) }
    private val robo = Typeface.create("sans-serif", Typeface.NORMAL)
    private val roboMed = Typeface.create("sans-serif-medium", Typeface.NORMAL)
    private val roboBold = Typeface.create("sans-serif", Typeface.BOLD)

    /** Space Grotesk – geometric display face used for headings & numbers. */
    fun sg(weight: Int): Typeface? = when {
        weight >= 600 -> sgBold
        weight >= 500 -> sgMed
        else -> sgReg
    }

    /** JetBrains Mono – used for package names, hashes and metric values. */
    fun jb(weight: Int): Typeface? = when {
        weight >= 600 -> jbBold
        weight >= 500 -> jbMed
        else -> jbReg
    }

    /** Roboto – body text. */
    fun roboto(weight: Int): Typeface = when {
        weight >= 700 -> roboBold
        weight >= 500 -> roboMed
        else -> robo
    }

    // ---- drawables ---------------------------------------------------------
    fun rounded(
        bg: Int,
        radiusDp: Number,
        strokeColor: Int? = null,
        strokeDp: Number = 1
    ): GradientDrawable = GradientDrawable().apply {
        shape = GradientDrawable.RECTANGLE
        cornerRadius = dp(radiusDp).toFloat()
        setColor(bg)
        if (strokeColor != null) setStroke(dp(strokeDp), strokeColor)
    }

    fun pill(bg: Int, strokeColor: Int? = null, strokeDp: Number = 1): GradientDrawable =
        GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = dp(999).toFloat()
            setColor(bg)
            if (strokeColor != null) setStroke(dp(strokeDp), strokeColor)
        }

    fun circle(color: Int): GradientDrawable = GradientDrawable().apply {
        shape = GradientDrawable.OVAL
        setColor(color)
    }

    /** Card with a soft radial colour wash from a top corner — the "hero" look. */
    fun radialCard(
        tint: Int,
        fillAlpha: Float,
        radiusDp: Number,
        border: Int,
        centerX: Float = 0.2f
    ): GradientDrawable = GradientDrawable().apply {
        shape = GradientDrawable.RECTANGLE
        cornerRadius = dp(radiusDp).toFloat()
        gradientType = GradientDrawable.RADIAL_GRADIENT
        colors = intArrayOf(alpha(tint, fillAlpha), CARD)
        gradientRadius = dp(260).toFloat()
        setGradientCenter(centerX, 0f)
        setStroke(dp(1), border)
    }

    // ---- text --------------------------------------------------------------
    fun text(
        str: CharSequence,
        sizeSp: Number,
        tf: Typeface?,
        color: Int,
        letterSpacing: Float = 0f,
        lineHeightMul: Float = 0f,
        upper: Boolean = false
    ): TextView = TextView(ctx).apply {
        text = if (upper) str.toString().uppercase() else str
        setTextSize(TypedValue.COMPLEX_UNIT_SP, sizeSp.toFloat())
        typeface = tf
        setTextColor(color)
        includeFontPadding = false
        if (letterSpacing != 0f) this.letterSpacing = letterSpacing
        if (lineHeightMul != 0f) setLineSpacing(0f, lineHeightMul)
    }

    // ---- containers --------------------------------------------------------
    fun col(): LinearLayout = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
    fun row(): LinearLayout = LinearLayout(ctx).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
    }

    fun scroll(content: View): ScrollView = ScrollView(ctx).apply {
        isFillViewport = false
        overScrollMode = View.OVER_SCROLL_NEVER
        addView(content, FrameLayout.LayoutParams(MP, WC))
    }

    // ---- LinearLayout child helper ----------------------------------------
    fun LinearLayout.add(
        v: View,
        w: Int = WC,
        h: Int = WC,
        weight: Float = 0f,
        top: Int = 0,
        left: Int = 0,
        right: Int = 0,
        bottom: Int = 0,
        gravity: Int = -1
    ) {
        val p = LinearLayout.LayoutParams(w, h, weight)
        p.setMargins(left, top, right, bottom)
        if (gravity != -1) p.gravity = gravity
        addView(v, p)
    }

    fun View.pad(l: Number, t: Number, r: Number, b: Number) {
        setPadding(dp(l), dp(t), dp(r), dp(b))
    }

    // ---- composite widgets -------------------------------------------------

    /** Coloured rounded square with a single letter — the app "icon". */
    fun appIcon(letter: String, bgColor: Int, sizeDp: Number, radiusDp: Number, fontSp: Number): TextView =
        text(letter, fontSp, sg(700), Color.WHITE).apply {
            gravity = Gravity.CENTER
            background = rounded(bgColor, radiusDp)
            layoutParams = ViewGroup.LayoutParams(dp(sizeDp), dp(sizeDp))
        }

    /** Bordered rounded square showing a risk score number. */
    fun scoreBadge(score: Int, color: Int, sizeDp: Number, radiusDp: Number, fontSp: Number): TextView =
        text(score.toString(), fontSp, sg(700), color).apply {
            gravity = Gravity.CENTER
            background = rounded(Color.TRANSPARENT, radiusDp, color, 2)
            layoutParams = ViewGroup.LayoutParams(dp(sizeDp), dp(sizeDp))
        }

    /** Small pill label (chips, tags). */
    fun chip(label: String, bg: Int, textColor: Int, mono: Boolean = false, upper: Boolean = false): TextView =
        text(label, if (mono) 10 else 10, if (mono) jb(500) else roboto(500), textColor, upper = upper).apply {
            background = rounded(bg, 6)
            setPadding(dp(7), dp(2), dp(7), dp(3))
        }

    /** Circular progress ring with centred big + small caption. */
    fun ring(
        sizeDp: Number,
        strokeDp: Number,
        pct: Float,
        color: Int,
        big: String,
        bigSp: Number,
        small: String,
        smallSp: Number = 9
    ): FrameLayout {
        val fl = FrameLayout(ctx)
        fl.layoutParams = ViewGroup.LayoutParams(dp(sizeDp), dp(sizeDp))
        val rv = RingView(ctx).apply {
            progressColor = color
            trackColor = TRACK
            strokeWidthPx = dp(strokeDp).toFloat()
            progress = pct
        }
        fl.addView(rv, FrameLayout.LayoutParams(MP, MP))
        val center = col().apply { gravity = Gravity.CENTER }
        center.addView(text(big, bigSp, sg(700), TEXT).apply { gravity = Gravity.CENTER })
        center.addView(text(small, smallSp, roboto(500), MUTED, letterSpacing = 0.05f).apply {
            gravity = Gravity.CENTER
        })
        fl.addView(center, FrameLayout.LayoutParams(WC, WC, Gravity.CENTER))
        fl.tag = rv   // expose ring for animation
        return fl
    }

    /** Percentage-filled horizontal track (permission bars / VT ratio). */
    fun progressBar(pct: Int, color: Int, heightDp: Number, trackColor: Int = TRACK): LinearLayout {
        val track = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            background = rounded(trackColor, 999)
            clipToOutline = true
        }
        val p = pct.coerceIn(0, 100)
        val fill = View(ctx).apply { background = rounded(color, 999) }
        track.add(fill, 0, dp(heightDp), weight = p.toFloat())
        if (p < 100) {
            val rest = View(ctx)
            track.add(rest, 0, dp(heightDp), weight = (100 - p).toFloat())
        }
        track.layoutParams = LinearLayout.LayoutParams(MP, dp(heightDp))
        return track
    }

    /** Make a view respond to taps with a light press feedback. */
    fun View.onTap(action: () -> Unit) {
        isClickable = true
        isFocusable = true
        setOnClickListener { action() }
    }
}
