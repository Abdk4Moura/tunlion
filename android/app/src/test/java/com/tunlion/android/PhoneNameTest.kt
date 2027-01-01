package com.tunlion.android

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Test

/** This phone's own word for itself: the owner-set device name, else the model; a typed name always wins. */
class PhoneNameTest {
    @Test fun theOwnerSetNameWinsOverTheModel() {
        assertEquals("Ada's Pixel", PhoneName.hint("Ada's Pixel", "Pixel 6a"))
        assertEquals("Ada's Pixel", PhoneName.hint("  Ada's Pixel ", "Pixel 6a"))
    }

    @Test fun aBlankOwnerSetNameFallsBackToTheModel() {
        assertEquals("Pixel 6a", PhoneName.hint("", "Pixel 6a"))
        assertEquals("Pixel 6a", PhoneName.hint("   ", "Pixel 6a"))
    }

    @Test fun aMissingOwnerSetNameFallsBackToTheModel() {
        assertEquals("Pixel 6a", PhoneName.hint(null, "Pixel 6a"))
    }

    @Test fun aTypedNameWinsAndABlankOneTakesTheSuggestion() = runBlocking {
        var asked = 0
        val suggest: suspend () -> String = { asked++; "adas-pixel" }
        assertEquals("kitchen", PhoneName.proposed(" kitchen ", suggest))
        assertEquals(0, asked)
        // The code join with an untouched field: the suggestion, never a blank left to a key suffix.
        assertEquals("adas-pixel", PhoneName.proposed("", suggest))
        assertEquals("adas-pixel", PhoneName.proposed("  ", suggest))
        assertEquals(2, asked)
    }
}
