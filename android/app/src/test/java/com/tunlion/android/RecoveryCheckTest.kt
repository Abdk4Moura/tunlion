package com.tunlion.android

import org.junit.Assert.*
import org.junit.Test

class RecoveryCheckTest {
    private val phrase = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima"

    @Test fun threeDistinctSortedPositionsInRange() {
        repeat(200) { seed ->
            val p = pickCheckPositions(12, kotlin.random.Random(seed))
            assertEquals(3, p.size)
            assertEquals(p.sorted(), p)
            assertEquals(3, p.toSet().size)
            assertTrue(p.all { it in 1..12 })
        }
    }

    @Test fun typedWordsMatchTrimmedAndCaseInsensitive() {
        assertEquals(emptyList<Int>(), mismatchedPositions(phrase, mapOf(2 to " Bravo", 7 to "golf ", 12 to "LIMA")))
        assertEquals(listOf(7), mismatchedPositions(phrase, mapOf(2 to "bravo", 7 to "gulf", 12 to "lima")))
        assertEquals(listOf(13), mismatchedPositions(phrase, mapOf(13 to "x")))
    }

    @Test fun stringsFollowTheStandard() {
        assertEquals("Type words 2, 7 and 12 from your paper.", RecoveryStrings.checkSub(listOf(2, 7, 12)))
        for (s in listOf(RecoveryStrings.WRITTEN, RecoveryStrings.CHECK_TITLE, RecoveryStrings.FINISH, RecoveryStrings.SHOW_AGAIN,
                RecoveryStrings.mismatch(4), RecoveryStrings.field(4))) {
            assertFalse(s, s.contains('\u2014'))
            assertFalse(s, Regex("""\b[A-Z]{3,}\b""").containsMatchIn(s))
        }
    }
}
