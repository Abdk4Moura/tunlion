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

internal fun reviewHook(debuggable: Boolean): ReviewHook? = if (!debuggable) null else try {
    Class.forName("com.tunlion.android.DebugReview").getDeclaredConstructor().newInstance() as ReviewHook
} catch (_: ReflectiveOperationException) { null }
