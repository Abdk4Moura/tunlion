package com.tunlion.android

import org.junit.Assert.*
import org.junit.Test

class PhoneNetTest {
    private val lengths = listOf(
        CorePhoneLength("3d", "3 days", "Let laptop use it for 3 days"),
        CorePhoneLength("1h", "1 hour", "Let laptop use it for 1 hour"),
    )

    private fun request(kind: CorePhoneRequestKind, default: String? = "3d", approve: Boolean = true, decline: Boolean = true) =
        CorePhoneRequest("id", kind, "laptop asks", "laptop", "your device",
            if (kind == CorePhoneRequestKind.EXIT) CoreButtons("Allow with fingerprint", "No, keep off", false)
            else CoreButtons("Confirm with fingerprint", "Decline", true),
            if (kind == CorePhoneRequestKind.EXIT) "All of laptop's internet traffic would go out through studio." else null,
            lengths, default, approve, decline, if (approve) null else "This phone holds no owner key.")

    @Test fun theHighlightedAnswerIsTheOneTheCoreSays() {
        val c = requestCard(request(CorePhoneRequestKind.EXIT), null)
        assertEquals(CardButton("No, keep off", approve = false), c.primary)
        assertEquals(CardButton("Allow with fingerprint", approve = true), c.secondary)
        assertEquals("Exit node request", c.label)
        assertNotNull(c.warning)
    }

    @Test fun aNetworkRequestSignsTheSentenceOfItsLength() {
        val c = requestCard(request(CorePhoneRequestKind.NETWORK), null)
        assertEquals(CardButton("Confirm with fingerprint", approve = true), c.primary)
        assertEquals(CardButton("Decline", approve = false), c.secondary)
        assertEquals("Let laptop use it for 3 days", c.signing)
        assertEquals("3d", c.length)
        assertTrue("one-touch: no picker", c.picker.isEmpty())
    }

    @Test fun aLongAskMustBePickedBeforeItCanBeApproved() {
        val open = requestCard(request(CorePhoneRequestKind.NETWORK, default = null), null)
        assertFalse(open.primary!!.enabled)
        assertEquals("Pick how long first.", open.signing)
        assertEquals(2, open.picker.size)
        val picked = requestCard(request(CorePhoneRequestKind.NETWORK, default = null), "1h")
        assertTrue(picked.primary!!.enabled)
        assertEquals("Let laptop use it for 1 hour", picked.signing)
    }

    @Test fun aPhoneThatCannotAnswerOffersNoButtonForIt() {
        val network = requestCard(request(CorePhoneRequestKind.NETWORK, approve = false, decline = false), null)
        assertNull(network.primary)
        assertNull(network.secondary)
        assertNotNull(network.cannot)
        val exit = requestCard(request(CorePhoneRequestKind.EXIT, approve = false), null)
        assertEquals("No, keep off", exit.primary?.text)
        assertNull(exit.secondary)
    }
}
