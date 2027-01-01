package com.tunlion.android

import android.content.Context
import android.os.Build
import android.provider.Settings

/**
 * This phone's own word for itself: the one place the app reads it. It is only the hint the core's
 * Core.proposed_name and Core.default_device_name take; a name the person typed always wins there.
 */
internal object PhoneName {
    /** The name the owner gave the phone (Settings > About phone > Device name) when set, else the model. */
    fun hint(ownerSet: String?, model: String): String = ownerSet?.trim()?.takeIf { it.isNotEmpty() } ?: model

    fun hint(context: Context): String =
        hint(Settings.Global.getString(context.contentResolver, Settings.Global.DEVICE_NAME), Build.MODEL)
}
