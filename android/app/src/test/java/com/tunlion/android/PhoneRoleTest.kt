package com.tunlion.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

/** Where this phone stands comes from the core's identity snapshot and its owner-key state, together. */
class PhoneRoleTest {
    private val fresh = CoreStatus(statusLoaded = true)
    private val joined = CoreStatus(statusLoaded = true, identityLoaded = true, membership = CoreMembership.JOINED)
    private val owner = CoreStatus(statusLoaded = true, identityLoaded = true, fingerprint = "1a2b3c4d")

    @Test fun aFreshPhoneHasNoOwnerLineAndOffersSetUp() {
        val role = phoneRole(fresh, CoreOwnerKeyState.NO_MESH)
        assertEquals(PhoneRole.FRESH, role)
        assertNull(homeRoleLine(role, CoreOwnerKeyState.NO_MESH))
        assertEquals(IncomingOffer.SET_UP_PHONE, incomingOffer(role, CoreOwnerKeyState.NO_MESH, canInvite = false))
    }

    // The demo on the owner's Pixel: joined through another device, chip owner key registered (READY).
    @Test fun aJoinedPhoneWithAChipOwnerKeySaysSoAndApproves() {
        val role = phoneRole(joined, CoreOwnerKeyState.READY)
        assertEquals(PhoneRole.JOINED_OWNER_KEY, role)
        assertEquals(RoleStrings.JOINED_KEY, homeRoleLine(role, CoreOwnerKeyState.READY))
        assertEquals(RoleStrings.SETTING_JOINED_KEY, identitySetting(role))
        assertEquals(IncomingOffer.APPROVE, incomingOffer(role, CoreOwnerKeyState.READY, canInvite = false))
    }

    @Test fun aJoinedPhoneWithoutAnOwnerKeySaysItHoldsNone() {
        for (key in listOf(CoreOwnerKeyState.NOT_SET_UP, CoreOwnerKeyState.NO_MESH, CoreOwnerKeyState.UNAVAILABLE)) {
            val role = phoneRole(joined, key)
            assertEquals(PhoneRole.JOINED, role)
            assertEquals(RoleStrings.JOINED_NO_KEY, homeRoleLine(role, key))
            assertEquals(RoleStrings.SETTING_JOINED, identitySetting(role))
        }
        // One can be set up here only where the core says NOT_SET_UP.
        assertEquals(IncomingOffer.SET_UP_KEY, incomingOffer(PhoneRole.JOINED, CoreOwnerKeyState.NOT_SET_UP, false))
        assertEquals(IncomingOffer.ELSEWHERE, incomingOffer(PhoneRole.JOINED, CoreOwnerKeyState.NO_MESH, false))
        // A key that no longer counts, or one this app can't use, is said as such.
        assertEquals(RoleStrings.JOINED_KEY_NOT_COUNTING, homeRoleLine(phoneRole(joined, CoreOwnerKeyState.NOT_COUNTING), CoreOwnerKeyState.NOT_COUNTING))
        assertEquals(RoleStrings.JOINED_OTHER_KEY, homeRoleLine(phoneRole(joined, CoreOwnerKeyState.OTHER_KEY_HERE), CoreOwnerKeyState.OTHER_KEY_HERE))
    }

    @Test fun aJoinedPhoneSaysNothingBeforeTheCoreAnswers() {
        val role = phoneRole(joined, null)
        assertEquals(PhoneRole.LOADING, role)
        assertNull(homeRoleLine(role, null))
        assertEquals(IncomingOffer.LOADING, incomingOffer(role, null, canInvite = false))
    }

    @Test fun theOwnerDeviceMakesCodesWhereTheCoreCan() {
        for (key in listOf(CoreOwnerKeyState.READY, CoreOwnerKeyState.NOT_SET_UP)) {
            val role = phoneRole(owner, key)
            assertEquals(PhoneRole.OWNER, role)
            assertNull(homeRoleLine(role, key))
            assertEquals(RoleStrings.SETTING_OWNER, identitySetting(role))
        }
        assertEquals(IncomingOffer.MAKE_CODES, incomingOffer(PhoneRole.OWNER, CoreOwnerKeyState.READY, canInvite = true))
        assertEquals(IncomingOffer.OWNER_NO_CODES, incomingOffer(PhoneRole.OWNER, CoreOwnerKeyState.READY, canInvite = false))
    }

    // Where this phone can't make a code there is no dead button: one row says what happens instead.
    @Test fun everyStateThatCantMakeACodeSaysWhatHappensInstead() {
        assertEquals(ConnectStrings.APPROVE_TITLE to ConnectStrings.WHY_APPROVE, noCodeRow(IncomingOffer.APPROVE))
        assertEquals(ConnectStrings.ELSEWHERE_TITLE to ConnectStrings.WHY_JOINED, noCodeRow(IncomingOffer.ELSEWHERE))
        assertEquals(ConnectStrings.ELSEWHERE_TITLE to ConnectStrings.WHY_JOINED, noCodeRow(IncomingOffer.SET_UP_KEY))
        assertEquals(ConnectStrings.VERSION_TITLE to ConnectStrings.WHY_VERSION, noCodeRow(IncomingOffer.OWNER_NO_CODES))
    }

    @Test fun noRoleOrConnectStringUsesADashAsPunctuation() {
        val strings = listOf(RoleStrings.JOINED_NO_KEY, RoleStrings.JOINED_KEY, RoleStrings.JOINED_KEY_NOT_COUNTING,
            RoleStrings.JOINED_OTHER_KEY, ConnectStrings.WHY_VERSION, ConnectStrings.WHY_APPROVE, ConnectStrings.WHY_JOINED,
            ConnectStrings.APPROVE_TITLE, ConnectStrings.ELSEWHERE_TITLE, LetInStrings.SUB, ConnectStrings.SHOW, LetInStrings.sub(uniffi.tunlion_core.LetInPath.NOBODY))
        for (s in strings) assertFalse(s, s.contains('\u2014') || s.contains('\u2013') || s.contains(" - "))
    }
}
