package com.tunlion.android

import org.junit.Assert.assertEquals
import org.junit.Test

class RouteWordTest {
    // A route the engine did not name is never called direct (review of the device page).
    @Test fun onlyANamedRouteIsDirect() {
        assertEquals("direct", linkWord(CoreProbe.Link(false, "direct", 14)))
        assertEquals("local network", linkWord(CoreProbe.Link(false, "lan", 3)))
        assertEquals("via relay", linkWord(CoreProbe.Link(true, "relay", 98)))
        assertEquals("connected", linkWord(CoreProbe.Link(false, "link", null)))
        assertEquals("connected", linkWord(CoreProbe.Link(false, "?", null)))
    }
}
