package com.tunlion.android

import android.content.Intent
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AvailabilityRestartTest {
    @Test fun anUpdateOrABootBringsBackOnlyWhatWasOn() {
        assertTrue(restartsAvailability(Intent.ACTION_MY_PACKAGE_REPLACED, wanted = true))
        assertTrue(restartsAvailability(Intent.ACTION_BOOT_COMPLETED, wanted = true))
        assertFalse(restartsAvailability(Intent.ACTION_MY_PACKAGE_REPLACED, wanted = false))
        assertFalse(restartsAvailability(Intent.ACTION_BOOT_COMPLETED, wanted = false))
        assertFalse(restartsAvailability("android.intent.action.SOMETHING_ELSE", wanted = true))
        assertFalse(restartsAvailability(null, wanted = true))
    }
}
