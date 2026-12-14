package com.tunlion.android

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AskMyPhoneTest {
    private fun card(id: String, state: CoreOwnerAskState) = CoreOwnerAskCard(id, "t", "s", emptyList(), null, "c", "q",
        listOf(10, 20, 30), state, null, 0, "k")

    @Test fun openCardsComeFirst() {
        val cards = listOf(card("a", CoreOwnerAskState.DECLINED), card("b", CoreOwnerAskState.OPEN), card("c", CoreOwnerAskState.EXPIRED))
        assertEquals(listOf("b", "a", "c"), orderedCards(cards).map { it.askId })
    }

    @Test fun sectionOnlyWhenSomethingIsThere() {
        assertFalse(asksVisible(null))
        assertFalse(asksVisible(CoreOwnerAsks(emptyList(), emptyList(), emptyList(), 1)))
        assertTrue(asksVisible(CoreOwnerAsks(emptyList(), listOf(CoreOwnerAskFlood("k", "l", "f")), emptyList(), 1)))
    }

    @Test fun sendHidesOnlyWhileSomethingWaits() {
        assertFalse(asksPending(null))
        assertFalse(asksPending(CoreOwnerAsks(listOf(card("a", CoreOwnerAskState.ACCEPTED)), emptyList(), emptyList(), 1)))
        assertTrue(asksPending(CoreOwnerAsks(listOf(card("a", CoreOwnerAskState.OPEN)), emptyList(), emptyList(), 1)))
        assertTrue(asksPending(CoreOwnerAsks(emptyList(), listOf(CoreOwnerAskFlood("k", "l", "f")), emptyList(), 1)))
    }

    // D1: overlays hidden and obscured touches dropped while any open ask is on screen.
    @Test fun guardHoldsUntilTheLastCardLeaves() {
        val calls = mutableListOf<String>()
        val guard = TouchGuard(object : TouchGuard.Shield {
            override fun hideOverlays(on: Boolean) { calls += "hide=$on" }
            override fun filterObscured(on: Boolean) { calls += "filter=$on" }
        })
        guard.acquire(); guard.acquire()
        assertEquals(listOf("hide=true", "filter=true"), calls)
        guard.release()
        assertTrue(guard.active)
        assertEquals(2, calls.size)
        guard.release()
        assertFalse(guard.active)
        assertEquals(listOf("hide=true", "filter=true", "hide=false", "filter=false"), calls)
        guard.release()
        assertEquals(4, calls.size)
    }

    @Test fun obscuredTouchesAreRefused() {
        assertTrue(obscured(android.view.MotionEvent.FLAG_WINDOW_IS_OBSCURED))
        assertTrue(obscured(android.view.MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED))
        assertFalse(obscured(0))
    }

    // "Seen" only for a notification really posted; none when notifications are off.
    @Test fun shownOnlyForPostedNotices() {
        val a = card("a", CoreOwnerAskState.OPEN).copy(askerKey = "laptop-key")
        val b = card("b", CoreOwnerAskState.OPEN).copy(askerKey = "nas-key")
        val c = card("c", CoreOwnerAskState.DECLINED).copy(askerKey = "nas-key")
        assertEquals(listOf("a"), shownByNotice(listOf(a, b, c), setOf("laptop-key")))
        assertEquals(emptyList<String>(), shownByNotice(listOf(a, b), emptySet()))
    }

    // An outside app can't open the demo: it needs a debuggable build, the extra, the adb-made file and Android 11+.
    @Test fun demoNeedsEveryGate() {
        assertTrue(demoAllowed(debuggable = true, asked = true, fileHere = true, sdk = 33))
        assertFalse(demoAllowed(debuggable = false, asked = true, fileHere = true, sdk = 33))
        assertFalse(demoAllowed(debuggable = true, asked = true, fileHere = false, sdk = 33))
        assertFalse(demoAllowed(debuggable = true, asked = false, fileHere = true, sdk = 33))
        assertFalse(demoAllowed(debuggable = true, asked = true, fileHere = true, sdk = 29))
    }

    @Test fun countIsOpenAsksOnly() {
        assertNull(openCount(CoreOwnerAsks(listOf(card("a", CoreOwnerAskState.ACCEPTED)), emptyList(), emptyList(), 1)))
        assertEquals("2", openCount(CoreOwnerAsks(listOf(card("a", CoreOwnerAskState.OPEN), card("b", CoreOwnerAskState.OPEN),
            card("c", CoreOwnerAskState.WITHDRAWN)), emptyList(), emptyList(), 1)))
    }

    @Test fun goneNoticesAreCancelled() {
        assertEquals(setOf("ask-nas"), staleTags(listOf("ask-laptop", "ask-nas"), listOf("ask-laptop")))
        assertEquals(emptySet<String>(), staleTags(listOf("ask-laptop"), listOf("ask-laptop", "ask-nas")))
    }

    @Test fun frameWordsAreTheSpecs() {
        assertEquals("Waiting on you", AskStrings.SECTION)
        assertEquals("Decline", AskStrings.DECLINE)
        assertEquals("Recent", AskStrings.RECENT)
        assertEquals("Requests", AskStrings.CHANNEL_NAME)
    }

    @Test fun aBuildWithoutTheAskEngineShowsNothing() = runBlocking {
        val core: TunlionCore = NoCore
        assertNull(core.ownerAsks(0))
        assertEquals(emptyList<CoreOwnerAskHistoryRow>(), core.ownerAskHistory(0))
        assertEquals(CoreOwnerAskResult.GONE, core.answerOwnerAsk("x", 1, true).result)
    }

    // The debug stub keeps to the frozen API's rules, so the screens are built against the real behaviour.
    @Test fun stubWrongNumberDeclines() {
        val asks = DemoAsks()
        val c = asks.asks().cards.first()
        val wrong = c.choices.first()
        val before = asks.generation()
        asks.markShown(c.askId)
        val a = asks.answer(c.askId, wrong, true)
        assertEquals(CoreOwnerAskResult.WRONG_NUMBER, a.result)
        assertEquals("That isn't the number on laptop. Nothing was signed.", a.line)
        assertEquals(CoreOwnerAskState.DECLINED, asks.asks().cards.first().state)
        assertNotEquals(before, asks.generation())
        assertEquals(CoreOwnerAskResult.GONE, asks.answer(c.askId, c.choices[1], true).result)
    }

    @Test fun stubRightNumberAcceptsAndDeclineNeedsNoNumber() {
        val asks = DemoAsks()
        val (first, second) = asks.asks().cards
        asks.markShown(first.askId); asks.markShown(second.askId)
        assertEquals(CoreOwnerAskResult.ACCEPTED, asks.answer(first.askId, first.choices[1], true).result)
        assertEquals(CoreOwnerAskResult.DECLINED, asks.answer(second.askId, 0, false).result)
        assertTrue(asks.asks().notices.isEmpty())
    }

    // 12.3: an unshown card is refused with NotYet and stays open; the card marks itself shown before any pick.
    @Test fun stubRefusesAnUnshownCard() {
        val asks = DemoAsks()
        val c = asks.asks().cards.first()
        val a = asks.answer(c.askId, c.choices[1], true)
        assertEquals(CoreOwnerAskResult.NOT_YET, a.result)
        assertEquals("This request just changed. Check it, then choose again.", a.line)
        assertEquals(CoreOwnerAskState.OPEN, asks.asks().cards.first().state)
    }

    @Test fun aPickMarksTheCardShownFirst() = runBlocking {
        val calls = mutableListOf<String>()
        val core = object : TunlionCore by NoCore {
            override suspend fun markOwnerAskShown(askId: String) { calls += "shown:$askId" }
            override suspend fun answerOwnerAsk(askId: String, number: Int, accept: Boolean): CoreOwnerAskAnswer {
                calls += "answer:$askId:$number:$accept"; return CoreOwnerAskAnswer(CoreOwnerAskResult.ACCEPTED, "ok")
            }
        }
        answerAsk(core, "x", 42, true)
        answerAsk(core, "y", 0, false)
        assertEquals(listOf("shown:x", "answer:x:42:true", "shown:y", "answer:y:0:false"), calls)
    }

    @Test fun stubThroughTheCardPathAnswers() = runBlocking {
        val core = DemoCore()
        val c = core.ownerAsks(0)!!.cards.first()
        assertEquals(CoreOwnerAskResult.ACCEPTED, answerAsk(core, c.askId, c.choices[1], true).result)
    }

    @Test fun stubCardsKeepTheSpecsShape() {
        asksOf(DemoAsks()).cards.forEach { c ->
            assertEquals(3, c.choices.size)
            assertEquals(3, c.choices.toSet().size)
            assertTrue(c.choices.all { it in 10..99 })
            assertTrue(c.caution.startsWith("Only accept what you just started on "))
            assertTrue(c.question.startsWith("Which number does "))
            assertTrue(c.sub.startsWith("asked by "))
        }
        asksOf(DemoAsks()).notices.forEach { assertEquals("A request is waiting", it.publicText) }
    }

    private fun asksOf(d: DemoAsks) = d.asks()
}

/** A core with every optional engine absent. */
private object NoCore : TunlionCore {
    private fun no(): Nothing = throw UnsupportedOperationException()
    override fun status() = no()
    override suspend fun refresh() = no()
    override suspend fun prepareIdentity() = no()
    override suspend fun confirmIdentity(phrase: String) = no()
    override fun discardIdentity() = no()
    override suspend fun start() = no()
    override suspend fun stop() = no()
    override suspend fun joinCode(code: String, name: String, joinAs: JoinAs?): CoreJoinOutcome = no()
    override suspend fun receiveCode(code: String) = no()
    override suspend fun previewInvitation(bytes: ByteArray) = no()
    override suspend fun joinInvitation(bytes: ByteArray, name: String) = no()
    override suspend fun answerOwner(devicePub: String, yes: Boolean) = no()
    override suspend fun devicePolicy(name: String) = no()
    override suspend fun forgetDevice(name: String) = no()
    override suspend fun cutOffDevice(name: String) = no()
    override suspend fun restoreDevice(name: String) = no()
    override suspend fun grantCapability(device: String, action: CoreActionKind) = no()
    override suspend fun revokeCapability(device: String, action: CoreActionKind) = no()
    override suspend fun sendFiles(deviceId: String?, files: List<android.net.Uri>, onCode: (String) -> Unit) = no()
}
