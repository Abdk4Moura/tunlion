package com.tunlion.android

import android.graphics.Bitmap
import androidx.compose.runtime.Composable

/**
 * A design-review editor that a debug build supplies (src/debug DebugReview).
 * A release build has none, so shaking there opens the ordinary feedback
 * editor. Nothing in the main source set writes review files.
 */
interface ReviewHook {
    @Composable fun Editor(shot: Bitmap, screen: String, onDismiss: () -> Unit)
}

/** The screen in front, for a review note: set by TunlionApp as the destination changes. */
object CurrentScreen {
    @Volatile var name: String = "HOME"
}

/**
 * Names what a window shows, for tools that look at the app: the review captures know a screen
 * by this, never by its words. A tag only, nothing is drawn and nothing behaves differently.
 * A page's tag comes from its route, so a new screen has one; a sheet or dialog gives its name.
 */
internal fun screenTag(name: String? = null, route: String = CurrentScreen.name): String =
    "screen:" + route.lowercase() + (name?.let { "/$it" } ?: "")

internal fun reviewHook(debuggable: Boolean): ReviewHook? = if (!debuggable) null else try {
    Class.forName("com.tunlion.android.DebugReview").getDeclaredConstructor().newInstance() as ReviewHook
} catch (_: ReflectiveOperationException) { null }
