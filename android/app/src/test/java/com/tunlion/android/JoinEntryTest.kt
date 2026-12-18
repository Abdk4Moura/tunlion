package com.tunlion.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

/** What a typed text is lives in the core (join_input.rs tests); this pins only how the field draws it. */
class JoinEntryTest {
    @Test fun piecesDrawWordsAndTheNumber() {
        assertEquals(listOf(JoinEntry.Piece("brave", false), JoinEntry.Piece("otter", false), JoinEntry.Piece("31", true)),
            JoinEntry.pieces("brave-otter-31"))
        assertEquals(listOf(JoinEntry.Piece("brave", false), JoinEntry.Piece("", false)), JoinEntry.pieces("brave-"))
        assertEquals(emptyList<JoinEntry.Piece>(), JoinEntry.pieces(""))
    }

    @Test fun capabilitiesUseTheGlossary() {
        assertEquals("send files", capabilityWords("inbox"))
        assertEquals("open folders", capabilityWords("mount"))
        assertEquals("open a shell", capabilityWords("shell"))
        assertEquals("route:10.0.0.0/8", capabilityWords("route:10.0.0.0/8"))
    }

    /** Product text: no dash used as punctuation, sentence case, no em or en dash anywhere. */
    @Test fun joinAndConnectStringsHaveNoDashPunctuation() {
        val strings = listOf(JoinStrings, ConnectStrings).flatMap { table ->
            table.javaClass.declaredFields.filter { it.type == String::class.java }.map { it.isAccessible = true; it.get(table) as String }
        } + listOf(JoinStrings.invitationHeld(10), JoinStrings.keyHeld(10), JoinStrings.invitationFile(10),
            JoinStrings.invites("Ada"), JoinStrings.asTemporary("18:00"), JoinStrings.ended("18:00", "Ada"))
        for (s in strings) {
            assertFalse(s, s.contains('—') || s.contains('–') || s.contains(" - "))
        }
    }
}
