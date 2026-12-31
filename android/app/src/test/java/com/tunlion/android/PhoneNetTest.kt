package com.tunlion.android

import org.junit.Assert.*
import org.junit.Test

class PhoneNetTest {
    private val lengths = listOf(
        CorePhoneLength("3d", "3 days", "Let laptop use it for 3 days"),
        CorePhoneLength("1h", "1 hour", "Let laptop use it for 1 hour"),
    )

    private fun request(kind: CorePhoneRequestKind, default: String? = "3d", approve: Boolean = true, decline: Boolean = true) =
        CorePhoneRequest("id", kind, "laptop asks", "laptop", "your device", 0,
            if (kind == CorePhoneRequestKind.EXIT) "All of laptop's internet traffic would go out through studio." else null,
            lengths, default, approve, decline, if (approve) null else "This phone holds no owner key.")

    @Test fun anExitRequestDefaultsToNo() {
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

    @Test fun ownDeviceMakesACodeHereOrSaysWhere() {
        val here = letInPlan(LetInForm(LetInPath.OWN_DEVICE, canInvite = true))
        assertEquals(LetInAction.Code(CoreInviteKind.OWN_DEVICE, null), here.action)
        assertTrue(here.line, here.line.contains("after you check its name and key"))
        val not = letInPlan(LetInForm(LetInPath.OWN_DEVICE, canInvite = false))
        assertEquals(LetInAction.Command("tunlion add"), not.action)
    }

    @Test fun theJoinKeyPreviewAndCommandComeFromTheSameChoices() {
        val one = letInPlan(LetInForm(LetInPath.NOBODY, canInvite = true, group = " ci ", length = 2))
        assertEquals(LetInAction.Command("tunlion join-key create --group ci --expires 30d"), one.action)
        assertTrue(one.line, one.line.startsWith("One device can join group ci with this key for 30 days; it stays until you remove it."))
        val many = letInPlan(LetInForm(LetInPath.NOBODY, canInvite = false, group = "ci", temporary = true, many = true, length = 0))
        assertEquals(LetInAction.Command("tunlion join-key create --group ci --expires 1d --reusable --ephemeral"), many.action)
        assertTrue(many.line, many.line.startsWith("Any number of devices can join group ci with this key for 1 day; each is removed when it ends."))
    }

    @Test fun aGroupNameThatWouldNotPasteSafelyOffersNoCommand() {
        for (bad in listOf("", "two words", "-x", "a;rm", "a\$(b)", "@all", "a*", "a".repeat(65))) {
            val p = letInPlan(LetInForm(LetInPath.NOBODY, canInvite = true, group = bad))
            assertNull(bad, p.action)
        }
    }

    @Test fun aPersonsCodeSendsFilesForTheChosenTime() {
        val p = letInPlan(LetInForm(LetInPath.PERSON, canInvite = true, length = 2))
        assertEquals(LetInAction.Code(CoreInviteKind.PERSON, 604_800L), p.action)
        assertEquals("Whoever uses this code can send files to this phone, nothing more. The code works for 7 days.", p.line)
        assertEquals("Whoever uses this code can send files to this phone, nothing more. The code works until midnight tonight.",
            letInPlan(LetInForm(LetInPath.PERSON, canInvite = true, length = 1)).line)
        assertEquals(LetInAction.Command("tunlion add --for person"),
            letInPlan(LetInForm(LetInPath.PERSON, canInvite = false)).action)
    }

    @Test fun laterShowsWhatIsWaiting() {
        assertNull(letInPlan(LetInForm(LetInPath.LATER, canInvite = true, waiting = 0)).action)
        val one = letInPlan(LetInForm(LetInPath.LATER, canInvite = true, waiting = 1))
        assertEquals(LetInAction.Requests, one.action)
        assertTrue(one.line, one.line.startsWith("1 request is waiting"))
        assertTrue(letInPlan(LetInForm(LetInPath.LATER, canInvite = true, waiting = 2)).line.startsWith("2 requests are waiting"))
    }
}
