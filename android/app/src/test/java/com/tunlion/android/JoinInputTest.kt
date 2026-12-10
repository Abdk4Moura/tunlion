package com.tunlion.android

import org.junit.Assert.assertEquals
import org.junit.Test

class JoinInputTest {
    @Test fun invitationTextAndJoinKeysAreInvitations() {
        assertEquals(JoinText.INVITATION, joinText("filament-invite:v2:abc"))
        assertEquals(JoinText.INVITATION, joinText("  filament-invite:v2:abc\n"))
    }

    @Test fun pairingCodesInAnyCaseOrSpacing() {
        assertEquals(JoinText.PAIRING_CODE, joinText("brave-otter-3141"))
        assertEquals(JoinText.PAIRING_CODE, joinText("Brave Otter 3141"))
        assertEquals(JoinText.PAIRING_CODE, joinText(" brave  otter-3141 "))
    }

    @Test fun authKeysTransferCodesAndTheRest() {
        assertEquals(JoinText.AUTH_KEY, joinText("tlk_5h3Xy"))
        assertEquals(JoinText.TRANSFER_CODE, joinText("brave-otter-314"))
        assertEquals(JoinText.UNKNOWN, joinText("hello"))
        assertEquals(JoinText.UNKNOWN, joinText(""))
        assertEquals(JoinText.UNKNOWN, joinText("brave-otter-31415"))
    }

    @Test fun eachInputGoesToItsCoreCall() {
        assertEquals(JoinRoute.KEY, joinRoute(joinText("tlk_5h3Xy"), codeSupported = false))
        assertEquals(JoinRoute.KEY, joinRoute(joinText("tlk_5h3Xy"), codeSupported = true))
        assertEquals(JoinRoute.INVITATION_REVIEW, joinRoute(joinText("filament-invite:v2:x"), codeSupported = false))
        assertEquals(JoinRoute.INVITATION_REVIEW, joinRoute(joinText("something else"), codeSupported = true))
        assertEquals(JoinRoute.CODE, joinRoute(joinText("brave-otter-3141"), codeSupported = true))
        assertEquals(JoinRoute.CODE_NOT_YET, joinRoute(joinText("brave-otter-3141"), codeSupported = false))
        assertEquals(JoinRoute.TRANSFER, joinRoute(joinText("brave-otter-314"), codeSupported = true))
    }
}
