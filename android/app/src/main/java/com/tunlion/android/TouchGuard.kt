package com.tunlion.android

import android.app.Activity
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.pointerInteropFilter
import androidx.compose.ui.platform.LocalContext

/**
 * Tapjacking guard for screens whose answer gives something away (the owner
 * consent, an owner ask): while one is on screen, other apps' overlay windows
 * are hidden (API 31+) and touches that came through or under another window
 * are dropped. Counted, so two guarded parts on screen keep it on until the
 * last one leaves.
 */
internal class TouchGuard(private val shield: Shield) {
    interface Shield {
        fun hideOverlays(on: Boolean)
        fun filterObscured(on: Boolean)
    }
    private var holders = 0
    val active: Boolean get() = holders > 0
    @Synchronized fun acquire() { if (holders++ == 0) { shield.hideOverlays(true); shield.filterObscured(true) } }
    @Synchronized fun release() { if (holders > 0 && --holders == 0) { shield.hideOverlays(false); shield.filterObscured(false) } }
}

/** The guard's effect on one activity's window. */
internal fun windowShield(activity: Activity) = object : TouchGuard.Shield {
    override fun hideOverlays(on: Boolean) {
        if (android.os.Build.VERSION.SDK_INT >= 31) activity.window.setHideOverlayWindows(on)
    }
    override fun filterObscured(on: Boolean) { activity.window.decorView.filterTouchesWhenObscured = on }
}

private val guards = java.util.WeakHashMap<Activity, TouchGuard>()

internal fun touchGuardFor(activity: Activity): TouchGuard =
    synchronized(guards) { guards.getOrPut(activity) { TouchGuard(windowShield(activity)) } }

/** Holds the window guard for as long as the calling composable is on screen. */
@Composable
internal fun GuardWindowWhileShown(key: Any? = Unit) {
    val activity = LocalContext.current as? Activity ?: return
    DisposableEffect(key) {
        val guard = touchGuardFor(activity)
        guard.acquire()
        onDispose { guard.release() }
    }
}

/** A touch that came through or under another app's window, which a guarded answer must not take. */
internal fun obscured(flags: Int): Boolean =
    (flags and android.view.MotionEvent.FLAG_WINDOW_IS_OBSCURED) != 0 ||
        (flags and android.view.MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0

/** Swallows any touch that arrived obscured by another window, before the controls inside see it. */
@OptIn(ExperimentalComposeUiApi::class)
internal fun Modifier.dropObscured(): Modifier = pointerInteropFilter { event -> obscured(event.flags) }
