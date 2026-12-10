package com.tunlion.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TouchGuardTest {
    @Test fun theGuardHoldsUntilTheLastHolderLeaves() {
        val calls = mutableListOf<String>()
        val guard = TouchGuard(object : TouchGuard.Shield {
            override fun hideOverlays(on: Boolean) { calls += "hide=$on" }
            override fun filterObscured(on: Boolean) { calls += "filter=$on" }
        })
        guard.acquire(); guard.acquire()
        assertEquals(listOf("hide=true", "filter=true"), calls)
        guard.release()
        assertTrue(guard.active)
        guard.release()
        assertFalse(guard.active)
        assertEquals(listOf("hide=true", "filter=true", "hide=false", "filter=false"), calls)
        guard.release()
        assertEquals("an extra release changes nothing", 4, calls.size)
    }

    @Test fun obscuredTouchesAreRefused() {
        assertTrue(obscured(android.view.MotionEvent.FLAG_WINDOW_IS_OBSCURED))
        assertTrue(obscured(android.view.MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED))
        assertFalse(obscured(0))
    }
}
