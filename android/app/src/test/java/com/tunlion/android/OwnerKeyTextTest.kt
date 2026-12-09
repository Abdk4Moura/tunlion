package com.tunlion.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class OwnerKeyTextTest {
    private val all = listOf(OwnerKeyStrings.GROUP, OwnerKeyStrings.ROW, OwnerKeyStrings.TITLE, OwnerKeyStrings.NOT_SET_UP,
        OwnerKeyStrings.READY, OwnerKeyStrings.HEADING, OwnerKeyStrings.FACTS, OwnerKeyStrings.SET_UP, OwnerKeyStrings.DONE,
        OwnerKeyStrings.WORDS_HEADING, OwnerKeyStrings.WORDS_BODY, OwnerKeyStrings.ADD, OwnerKeyStrings.WRONG_WORDS,
        OwnerKeyStrings.CANCELLED, OwnerKeyStrings.NO_MESH, OwnerKeyStrings.NO_FINGERPRINT, OwnerKeyStrings.ALREADY,
        OwnerKeyStrings.chipRefused("x"), OwnerKeyStrings.failed("x"))

    @Test fun the_spec_strings_word_for_word() {
        assertEquals("This phone's security chip", OwnerKeyStrings.ROW)
        assertEquals("Not set up", OwnerKeyStrings.NOT_SET_UP)
        assertEquals("Use this phone to approve owner actions", OwnerKeyStrings.HEADING)
        assertEquals("Your fingerprint unlocks it. It never leaves this phone.", OwnerKeyStrings.FACTS)
        assertEquals("Set up with fingerprint", OwnerKeyStrings.SET_UP)
        assertEquals("This phone can now approve owner actions.", OwnerKeyStrings.DONE)
        assertEquals("Ready", OwnerKeyStrings.READY)
    }

    @Test fun no_dashes_hex_or_commands() {
        for (s in all) {
            assertFalse(s, s.contains('—') || s.contains('–'))
            assertFalse(s, s.contains("tunlion owner"))
        }
    }

    @Test fun every_state_has_a_row_value() {
        for (state in CoreOwnerKeyState.entries) assertFalse(ownerKeyValue(state).isEmpty())
    }

    @Test fun compressed_keys_carry_the_parity_of_y() {
        val gen = java.security.KeyPairGenerator.getInstance("EC").apply { initialize(java.security.spec.ECGenParameterSpec("secp256r1")) }
        repeat(8) {
            val pub = gen.generateKeyPair().public as java.security.interfaces.ECPublicKey
            val c = ChipKey.compress(pub)
            assertEquals(33, c.size)
            assertEquals(if (pub.w.affineY.testBit(0)) 3 else 2, c[0].toInt())
            assertEquals(pub.w.affineX, java.math.BigInteger(1, c.copyOfRange(1, 33)))
        }
    }
}
