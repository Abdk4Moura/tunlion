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
}
