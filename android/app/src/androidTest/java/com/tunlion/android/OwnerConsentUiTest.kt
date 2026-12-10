package com.tunlion.android

import android.net.Uri
import androidx.activity.ComponentActivity
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import kotlinx.coroutines.CompletableDeferred
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

/**
 * The joiner's consent, driven through the real TunlionApp: an own-device
 * invitation is joined, the core's question is shown, and every answer (a
 * button or Back) reaches the core bound to that join.
 */
class OwnerConsentUiTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    private val question = "The invitation says its owner is \"Ada\" (owner key 1a2b3c4d). " +
        "Joining as one of its devices gives that owner full control of this device. Continue?"
    private val join = "ab".repeat(32)
    private val bytes = "filament-invite:v2:own-device".toByteArray()

    private fun open(core: ConsentCore) {
        compose.setContent { TunlionTheme { TunlionApp(core, false, {}, {}, {}, openedInvitation = bytes) } }
        compose.onNodeWithContentDescription("Actions").performClick()
        compose.onNodeWithText("Connect a device or share access").performClick()
        compose.onNodeWithText("I have a code or an invitation").performScrollTo().performClick()
        // Join is offered once the core's preview is in.
        compose.waitUntil(5_000) { compose.onAllNodes(hasText("Join") and isEnabled()).fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithText("Join").performScrollTo().performClick()
        compose.waitForIdle()
        compose.onNodeWithTag("consent-question").assertTextEquals(question)
    }

    private fun systemBack() = compose.runOnUiThread { compose.activity.onBackPressedDispatcher.onBackPressed() }

    @Test fun theCoreQuestionIsShownExactlyAndNothingIsAnsweredYet() {
        val core = ConsentCore()
        open(core)
        compose.onNodeWithText("[y/N]", substring = true).assertDoesNotExist()
        compose.onNodeWithText(ConsentStrings.HINT).assertExists()
        assertEquals(emptyList<Pair<String, Boolean>>(), core.answers)
    }

    @Test fun backAnswersNoForThisJoin() {
        val core = ConsentCore(outcomes = mapOf(false to CoreOwnerOutcome.DECLINED))
        open(core)
        systemBack()
        compose.waitForIdle()
        compose.onNodeWithTag("consent-outcome").assertTextEquals(ConsentStrings.DECLINED)
        assertEquals(listOf(join to false), core.answers)
    }

    @Test fun onlyTheYesButtonSendsYesForThisJoin() {
        val core = ConsentCore(outcomes = mapOf(true to CoreOwnerOutcome.RECORDED))
        open(core)
        compose.onNodeWithContentDescription(ConsentStrings.YES_SPOKEN).performClick()
        compose.waitForIdle()
        compose.onNodeWithTag("consent-outcome").assertTextEquals(ConsentStrings.ACCEPTED)
        assertEquals(listOf(join to true), core.answers)
    }

    @Test fun backIsHeldWhileAnAnswerIsUnderWay() {
        val gate = CompletableDeferred<Unit>()
        val core = ConsentCore(outcomes = mapOf(true to CoreOwnerOutcome.RECORDED), gate = gate)
        open(core)
        compose.onNodeWithContentDescription(ConsentStrings.YES_SPOKEN).performClick()
        compose.waitUntil(5_000) { core.answers.isNotEmpty() }
        systemBack()
        compose.waitForIdle()
        // Still on the question: Back neither left the screen nor sent a No.
        compose.onNodeWithTag("consent-question").assertExists()
        assertEquals(listOf(join to true), core.answers)
        gate.complete(Unit)
        compose.waitUntil(5_000) { compose.onAllNodesWithTag("consent-outcome").fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithTag("consent-outcome").assertTextEquals(ConsentStrings.ACCEPTED)
    }

    @Test fun aNoAfterARecordedYesIsNotReportedAsADecline() {
        val core = ConsentCore(outcomes = mapOf(false to CoreOwnerOutcome.ALREADY_RECORDED))
        open(core)
        compose.onNodeWithContentDescription(ConsentStrings.NO_SPOKEN).performClick()
        compose.waitForIdle()
        compose.onNodeWithTag("consent-outcome").assertTextEquals(ConsentStrings.ALREADY)
    }

    /** An own-device invitation join with a consent question; records every answer it is given. */
    private inner class ConsentCore(
        private val outcomes: Map<Boolean, CoreOwnerOutcome> = emptyMap(),
        private val gate: CompletableDeferred<Unit>? = null,
    ) : TunlionCore {
        val answers = java.util.Collections.synchronizedList(mutableListOf<Pair<String, Boolean>>())
        private val snapshot = CoreStatus(statusLoaded = true, identityLoaded = true, fingerprint = "12345678",
            engineLinked = true, enrollmentSupported = true)
        override fun status() = snapshot
        override suspend fun refresh() = snapshot
        override suspend fun previewInvitation(bytes: ByteArray): InvitationPreviewResult =
            InvitationPreviewResult.Previewed(InvitationPreview("Ada", InvitationRelationship.OWN_DEVICE, listOf("transfer"),
                1_893_456_000L, 86_400L, 1L, reusable = false, ephemeral = false, expired = false))
        override suspend fun joinInvitation(bytes: ByteArray, name: String): CoreJoinOutcome =
            CoreJoinOutcome.Joined(question, join)
        override suspend fun answerOwner(devicePub: String, yes: Boolean): CoreOwnerAnswer {
            answers += devicePub to yes
            gate?.await()
            return outcomes[yes]?.let { CoreOwnerAnswer.Answered(it) }
                ?: CoreOwnerAnswer.Failed(CoreResult.Failure(CoreErrorKind.INTERNAL, "unexpected"))
        }
        private fun no(): Nothing = error("This UI test must not call a core operation")
        override suspend fun prepareIdentity(): String = no()
        override suspend fun confirmIdentity(phrase: String): CoreResult = no()
        override fun discardIdentity() = Unit
        override suspend fun start(): CoreResult = no()
        override suspend fun stop(): CoreResult = no()
        override suspend fun joinCode(code: String, remember: Boolean): CoreResult = no()
        override suspend fun receiveCode(code: String): CoreResult = no()
        override suspend fun devicePolicy(name: String): CoreDevicePolicyResult = no()
        override suspend fun forgetDevice(name: String): CoreRemovalResult = no()
        override suspend fun cutOffDevice(name: String): CoreRemovalResult = no()
        override suspend fun restoreDevice(name: String): CoreRemovalResult = no()
        override suspend fun grantCapability(device: String, action: CoreActionKind): CoreCapabilityResult = no()
        override suspend fun revokeCapability(device: String, action: CoreActionKind): CoreCapabilityResult = no()
        override suspend fun sendFiles(deviceId: String?, files: List<Uri>, onCode: (String) -> Unit): CoreResult = no()
    }
}
