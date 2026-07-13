package com.sentinel.antivirus.ui

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.view.View

/**
 * A circular progress ring that mirrors the SVG rings in the reference design:
 * a full-circle track plus a rounded-cap arc starting at the top (12 o'clock).
 */
class RingView(context: Context) : View(context) {

    var progress: Float = 0f          // 0..100
        set(value) {
            field = value.coerceIn(0f, 100f)
            invalidate()
        }

    var trackColor: Int = 0x29949AA8
        set(value) { field = value; invalidate() }

    var progressColor: Int = 0xFF22D3EE.toInt()
        set(value) { field = value; invalidate() }

    var strokeWidthPx: Float = 8f
        set(value) { field = value; invalidate() }

    private val trackPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val arcPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val oval = RectF()

    override fun onDraw(canvas: Canvas) {
        val sw = strokeWidthPx
        val pad = sw / 2f
        oval.set(pad, pad, width - pad, height - pad)

        trackPaint.color = trackColor
        trackPaint.strokeWidth = sw
        canvas.drawArc(oval, 0f, 360f, false, trackPaint)

        arcPaint.color = progressColor
        arcPaint.strokeWidth = sw
        val sweep = progress / 100f * 360f
        canvas.drawArc(oval, -90f, sweep, false, arcPaint)
    }
}
