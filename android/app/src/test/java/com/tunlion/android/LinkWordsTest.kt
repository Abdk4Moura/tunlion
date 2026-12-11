package com.tunlion.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

/**
 * The five link states and the route words, one vocabulary everywhere.
 * What the UI shows comes only from what the core reported: route and
 * latency only when the core named them.
 */
class LinkWordsTest {
    @Test fun routeWordsOnlyWhenTheCoreNamesThem() {
        assertEquals("local network", routeWordForStatus("lan"))
        assertEquals("local network", routeWordForStatus("local network"))
        assertEquals("relayed", routeWordForStatus("relay"))
        assertEquals("relayed", routeWordForStatus("relayed"))
        assertEquals("direct", routeWordForStatus("direct"))
        assertEquals("direct", routeWordForStatus("direct-udp"))
        // A route the engine did not name has no route word: never "direct".
        assertEquals(null, routeWordForStatus("link"))
        assertEquals(null, routeWordForStatus(null))
        assertEquals(null, routeWordForStatus(""))
    }

    @Test fun onlineCarriesRouteAndLatencyWhenReported() {
        assertEquals("online · relayed · 98 ms", linkText(LinkState.Online("relayed", 98)))
        assertEquals("online · local network · 3 ms", linkText(LinkState.Online("lan", 3)))
        assertEquals("online · direct", linkText(LinkState.Online("direct", null)))
        assertEquals("online", linkText(LinkState.Online(null, null)))
        assertEquals("online", linkText(LinkState.Online("link", null)))
    }

    @Test fun theOtherStatesAreTheWordsTheCoreUses() {
        assertEquals("connecting", linkText(LinkState.Connecting))
        assertEquals("reconnecting", linkText(LinkState.Reconnecting))
        assertEquals("offline · seen 3 hours ago", linkText(LinkState.Offline("3 hours ago")))
        assertEquals("offline", linkText(LinkState.Offline("")))
        assertEquals("not reached yet", linkText(LinkState.NotReachedYet))
    }

    @Test fun spokenStatesReadAsSentences() {
        assertEquals("online, relayed, 98 ms", linkSpoken(LinkState.Online("relayed", 98)))
        assertEquals("offline, seen 3 hours ago", linkSpoken(LinkState.Offline("3 hours ago")))
        assertEquals("not reached yet", linkSpoken(LinkState.NotReachedYet))
    }

    @Test fun linkComesOnlyFromWhatTheCoreReported() {
        assertEquals(LinkState.Online("direct", 14), linkFromPresence(true, "direct", 14))
        assertEquals(LinkState.Online(null, null), linkFromPresence(true, null, null))
        assertEquals(LinkState.Offline(""), linkFromPresence(false, null, null))
        assertEquals(LinkState.NotReachedYet, linkFromPresence(null, null, null))
    }

    @Test fun aDeviceWithoutALinkFieldReadsFromItsCorePresence() {
        val live = CoreDevice(id = "d1", name = "nas", online = true, route = "relayed",
            plainLine = "", canSendFiles = false, canOpenShell = false)
        assertEquals("online · relayed", linkText(live.link))
        val unknown = CoreDevice(id = "d2", name = "box", online = null, route = null,
            plainLine = "", canSendFiles = false, canOpenShell = false)
        assertEquals(LinkState.NotReachedYet, unknown.link)
    }

    @Test fun aTimeoutNeverBlamesTheCodeOrTheTypist() {
        val line = honestFailureLine(
            CoreResult.Failure(CoreErrorKind.UNREACHABLE, "raw core text"), "Nothing was joined.")
        assertEquals(
            "The other device did not answer in time. Nothing was joined. Check that it is on and online, then try again.",
            line)
        assertFalse(line.contains("mistyped"))
        assertFalse(line.contains("already used"))
        assertFalse(line.contains("didn't work"))
    }

    @Test fun aConnectionFailureGetsItsOwnHonestLine() {
        val line = honestFailureLine(
            CoreResult.Failure(CoreErrorKind.NETWORK, "raw core text"), "Nothing was joined.")
        assertEquals(
            "The other device did not answer in time. Nothing was joined. Check that it is on and online, then try again.",
            line)
    }

    @Test fun aRefusalTheOtherSideMadeKeepsTheCoresOwnWords() {
        val line = honestFailureLine(
            CoreResult.Failure(CoreErrorKind.DENIED, "The receiver refused the transfer."), "Nothing was joined.")
        assertEquals("The receiver refused the transfer.", line)
    }
}
