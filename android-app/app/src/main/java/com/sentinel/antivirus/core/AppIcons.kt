package com.sentinel.antivirus.core

import android.content.Context
import android.graphics.drawable.Drawable

/**
 * Caches installed apps' launcher icons by package name. `getApplicationIcon`
 * is called once per app and the Drawable reused across every screen render, so
 * scrolling a list doesn't reload icons. A cached null means "no loadable icon"
 * (e.g. sample data that isn't really installed) — remembered so we don't retry
 * it every frame; the UI then falls back to the coloured first-letter tile.
 */
object AppIcons {

    private val cache = HashMap<String, Drawable?>()

    fun load(ctx: Context, pkg: String): Drawable? {
        if (cache.containsKey(pkg)) return cache[pkg]
        val icon = runCatching { ctx.packageManager.getApplicationIcon(pkg) }.getOrNull()
        cache[pkg] = icon
        return icon
    }
}
