package com.tunlion.android

import android.content.Context
import android.os.Build
import android.provider.Settings

/**
 * This phone's own word for itself: the one place the app chooses it. The core turns it into a
 * servable name (Core.suggest_device_name); the person may still type another, which always wins.
 */
internal object PhoneName {
    /** The name the owner gave the phone (Settings > About phone > Device name) when set, else the model. */
    fun hint(ownerSet: String?, model: String): String = ownerSet?.trim()?.takeIf { it.isNotEmpty() } ?: model

    fun hint(context: Context): String =
        hint(Settings.Global.getString(context.contentResolver, Settings.Global.DEVICE_NAME), Build.MODEL)

    /** The name this phone proposes when it introduces itself: what the person typed, else [default]. */
    suspend fun proposed(typed: String, default: suspend () -> String): String = typed.trim().ifEmpty { default() }
}
