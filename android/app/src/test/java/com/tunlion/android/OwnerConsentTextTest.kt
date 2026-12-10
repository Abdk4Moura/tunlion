package com.tunlion.android

import org.junit.Assert.*
import org.junit.Test

class OwnerConsentTextTest {
    @Test fun theTerminalLegendIsRemovedAndNothingElse() {
        val core = "The invitation says its owner is \"Ada\" (owner key 1a2b3c4d). Joining as one of its devices " +
            "gives that owner full control of this device. Continue? [y/N]:"
        assertEquals(core.removeSuffix(" [y/N]:"), consentQuestionText(core))
        assertEquals("Continue?", consentQuestionText("  Continue? [y/N]: "))
        assertEquals("Continue?", consentQuestionText("Continue?"))
        // A legend in the middle is the core's text, not the trailing prompt.
        assertEquals("a [y/N] b", consentQuestionText("a [y/N] b"))
    }

    @Test fun stringsFollowTheStandard() {
        val all = listOf(ConsentStrings.TITLE, ConsentStrings.HINT, ConsentStrings.NO, ConsentStrings.YES,
            ConsentStrings.NO_SPOKEN, ConsentStrings.YES_SPOKEN, ConsentStrings.ACCEPTED, ConsentStrings.DECLINED,
            ConsentStrings.NOT_WAITING, ConsentStrings.ALREADY, ConsentStrings.FAILED, ConsentStrings.NOTHING, ConsentStrings.DONE)
        for (s in all) {
            assertFalse(s, s.contains('\u2014'))
            assertFalse(s, Regex("""\b[A-Z]{3,}\b""").containsMatchIn(s))
            assertFalse(s, Regex("""\b[0-9a-f]{6,}\b""").containsMatchIn(s))
        }
        // Buttons and the title carry no full stop; sentences do.
        for (label in listOf(ConsentStrings.TITLE, ConsentStrings.NO, ConsentStrings.YES, ConsentStrings.DONE))
            assertFalse(label, label.endsWith("."))
        for (line in listOf(ConsentStrings.HINT, ConsentStrings.ACCEPTED, ConsentStrings.DECLINED,
                ConsentStrings.NOT_WAITING, ConsentStrings.ALREADY, ConsentStrings.FAILED, ConsentStrings.NOTHING))
            assertTrue(line, line.endsWith("."))
    }
}
