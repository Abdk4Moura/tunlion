package com.tunlion.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MembershipTest {
    // A phone that joined holds no owner fingerprint and, right after joining, knows no devices:
    // it is still set up, so Done never leads back to the first screen.
    @Test fun aJoinedPhoneIsSetUpWithoutAFingerprintOrDevices() {
        assertTrue(identityLoadedFrom(null, CoreMembership.JOINED, hasDevices = false))
        assertTrue(identityLoadedFrom(null, CoreMembership.MEMBER, hasDevices = false))
        assertFalse(identityLoadedFrom(null, CoreMembership.NONE, hasDevices = false))
        assertTrue(identityLoadedFrom("1a2b3c4d", CoreMembership.NONE, hasDevices = false))
        val joined = CoreStatus(statusLoaded = true, identityLoaded = true, membership = CoreMembership.JOINED)
        assertEquals(CoreIdentityState.JOINED, joined.identityState)
    }
}
