package com.tunlion.android

import org.junit.Assert.assertEquals
import org.junit.Test

/** This phone's own word for itself: the owner-set device name, else the model. */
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
}
