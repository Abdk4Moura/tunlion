package com.tunlion.android

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat

/**
 * The person's last choice on the availability switch, kept so an app update or a reboot never
 * silently takes the phone offline. Only the switch (start, stop) writes it.
 */
internal object AvailabilityChoice {
    private const val PREFS = "availability"
    private const val ON = "on"
    fun set(context: Context, on: Boolean) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(ON, on).apply()
    fun wanted(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(ON, false)
}

/** Whether a system broadcast should bring availability back: an update or a boot, and it was on. Pure. */
internal fun restartsAvailability(action: String?, wanted: Boolean): Boolean =
    wanted && (action == Intent.ACTION_MY_PACKAGE_REPLACED || action == Intent.ACTION_BOOT_COMPLETED)

/** Restarts availability after `install -r` (MY_PACKAGE_REPLACED) or a reboot, if it was on. */
class AvailabilityRestart : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (!restartsAvailability(intent.action, AvailabilityChoice.wanted(context))) return
        ContextCompat.startForegroundService(context, Intent(context, AvailabilityService::class.java))
    }
}
