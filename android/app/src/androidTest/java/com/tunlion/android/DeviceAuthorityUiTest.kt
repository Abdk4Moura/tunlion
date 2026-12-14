package com.tunlion.android

import android.net.Uri
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Rule
import org.junit.Test

/** UI contract tests only. Native transport proof lives in NativePeerAcceptanceTest. */
class DeviceAuthorityUiTest {
    @get:Rule val compose = createComposeRule()

    private fun open(snapshot: CoreStatus) {
        compose.setContent {
            TunlionTheme {
                TunlionApp(SnapshotCore(snapshot.copy(statusLoaded = true)), false, {}, {}, {})
            }
        }
    }

    /** The same entry point, but the caller supplies the fake core (policies, receipts). */
    private fun open(core: TunlionCore) {
        compose.setContent { TunlionTheme { TunlionApp(core, false, {}, {}, {}) } }
    }

    /** A loaded device list: an unloaded snapshot shows the opening spinner instead. */
    private fun deviceStatus(vararg devices: CoreDevice) = CoreStatus(
        statusLoaded = true, identityLoaded = true, fingerprint = "12345678",
        engineLinked = true, devices = devices.toList(),
    )

    @Test fun enrollmentCannotSilentlyUseLegacyPairing() {
        open(CoreStatus(identityLoaded = true, fingerprint = "12345678", engineLinked = true))
        compose.onNodeWithContentDescription("Actions").performClick()
        compose.onNodeWithText("Connect a device or share access").performClick()
        compose.onNodeWithText(JoinStrings.EMPTY_HINT).assertExists()
        // A way that can't work in this build is not shown at all.
        compose.onNodeWithText(ConnectStrings.MORE).performScrollTo().performClick()
        compose.onNodeWithText(JoinStrings.FILE).assertDoesNotExist()
        compose.onNodeWithTag("join-field").performTextInput("Brave Otter 3141")
        compose.onNodeWithText(JoinTextStrings.CODE_NOT_YET).assertExists()
        compose.onNodeWithText(JoinStrings.JOIN_CODE).assertDoesNotExist()
        // A pasted invitation is recognised, and this build says it can't open it.
        compose.onNodeWithTag("join-field").performTextClearance()
        compose.onNodeWithTag("join-field").performTextInput("filament-invite:v2:opaque")
        compose.onNodeWithText(JoinStrings.INVITATION_OFF).assertExists()
        compose.onNodeWithText(JoinStrings.JOIN).assertDoesNotExist()
    }

    @Test fun linkedInvitationSurfaceOffersPickerButNotSpokenCodeEnrollment() {
        open(CoreStatus(identityLoaded = true, fingerprint = "12345678", engineLinked = true, enrollmentSupported = true))
        compose.onNodeWithContentDescription("Actions").performClick()
        compose.onNodeWithText("Connect a device or share access").performClick()
        compose.onNodeWithText(ConnectStrings.MORE).performScrollTo().performClick()
        compose.onNodeWithText(JoinStrings.FILE).performScrollTo().assertIsEnabled()
        // No bytes have been previewed, so nothing can be joined.
        compose.onNodeWithText(JoinStrings.JOIN).assertDoesNotExist()
        compose.onNodeWithTag("invitation-preview").assertDoesNotExist()
    }

    /** Invitation text pasted into the code field goes through the core's preview, then Join, like a file. */
    @Test fun pastedInvitationTextIsPreviewedAndJoinedByTheCore() {
        val core = InvitationCore(InvitationPreviewResult.Previewed(preview(expired = false)))
        open(core)
        // A phone with no identity yet: the first screen leads to the join.
        compose.onNodeWithText("I have a code or an invitation").performScrollTo().performClick()
        // The one field recognises invitation text as it lands and the core previews it at once.
        compose.onNodeWithTag("join-field").performTextInput("filament-invite:v2:pasted-text")
        compose.waitForIdle()
        assertEquals("filament-invite:v2:pasted-text", core.previewed?.toString(Charsets.UTF_8))
        compose.onNodeWithTag("invitation-preview").performScrollTo().assertExists()
        compose.onNodeWithText(JoinStrings.JOIN).performScrollTo().assertIsEnabled().performClick()
        compose.waitForIdle()
        assertEquals("filament-invite:v2:pasted-text", checkNotNull(core.joined).first.toString(Charsets.UTF_8))
    }

    @Test fun aPastedJoinKeyJoinsThroughTheCoreAndTheFieldLetsGo() {
        // A real token's shape: tlk_ and base58 of 24 bytes.
        val key = "tlk_fG94cPF6QuesCJLeFYz1ghNdA2NFxhkM"
        val core = KeyCore()
        open(core)
        compose.onNodeWithContentDescription("Actions").performClick()
        compose.onNodeWithText("Connect a device or share access").performClick()
        compose.onNodeWithTag("join-field").performTextInput(key)
        compose.onNodeWithText(JoinStrings.KEY_READY).assertExists()
        // The key is never drawn, only what it is and its length.
        compose.onNodeWithText(key, substring = true).assertDoesNotExist()
        compose.onNodeWithText(JoinStrings.JOIN_KEY).performScrollTo().assertIsEnabled().performClick()
        compose.waitForIdle()
        assertEquals(key to "Pixel test", core.joined)
        compose.onNodeWithText(OnboardingStrings.JOINED).assertExists()
    }

    @Test fun aKeyJoinAsOneOfMyDevicesShowsTheCoresWaitingState() {
        val core = MineKeyCore()
        open(core)
        compose.onNodeWithContentDescription("Actions").performClick()
        compose.onNodeWithText("Connect a device or share access").performClick()
        compose.onNodeWithTag("join-field").performTextInput("tlk_fG94cPF6QuesCJLeFYz1ghNdA2NFxhkM")
        // The choice is offered, nothing preselected: Join waits for it.
        compose.onNodeWithText(JoinStrings.JOIN_KEY).performScrollTo().assertIsNotEnabled()
        compose.onNodeWithText(JoinStrings.AS_MINE).performScrollTo().performClick()
        compose.onNodeWithText(JoinStrings.JOIN_KEY).performScrollTo().assertIsEnabled().performClick()
        compose.waitForIdle()
        assertEquals(JoinAs.OWN_DEVICE, core.asked)
        compose.onNodeWithTag("join-waiting").assertExists()
        compose.onNodeWithText("57").assertExists()
        compose.onNodeWithText("approve a0533b3a with the number 57", substring = true).assertExists()
    }

    private fun review(core: InvitationCore, invitation: ByteArray, onJoin: (ByteArray, String) -> Unit) {
        compose.setContent {
            TunlionTheme {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    InvitationReview(core, invitation, "Pixel test", busy = false, onJoin = onJoin)
                }
            }
        }
    }

    private fun preview(expired: Boolean) = InvitationPreview(
        ownerName = "Ada's laptop",
        relationship = InvitationRelationship.TEMPORARY_WORKER,
        requestedCapabilities = listOf("inbox", "route:10.0.0.0/8"),
        expires = 1_893_456_000L,
        maxOffline = 86_400L,
        maxUses = 1L,
        reusable = false,
        ephemeral = true,
        expired = expired,
    )

    @Test fun previewShowsCoreFieldsAndJoinReceivesExactlyThePreviewedBytes() {
        val invitation = "filament-invite:v2:opaque-to-kotlin".toByteArray()
        val core = InvitationCore(InvitationPreviewResult.Previewed(preview(expired = false)))
        review(core, invitation) { bytes, name -> runBlocking { core.joinInvitation(bytes, name) } }
        compose.onNodeWithTag("invitation-preview").performScrollTo().assertExists()
        compose.onNodeWithText(JoinStrings.invites("Ada's laptop")).performScrollTo().assertExists()
        compose.onNodeWithText(JoinStrings.asTemporary(whenWords(1_893_456_000L))).performScrollTo().assertExists()
        compose.onNodeWithText("send files\nroute:10.0.0.0/8").performScrollTo().assertExists()
        compose.onNodeWithText(whenWords(1_893_456_000L)).performScrollTo().assertExists()
        compose.onNodeWithText("1 day").performScrollTo().assertExists()
        compose.onNodeWithText(JoinStrings.ended(whenWords(1_893_456_000L), "Ada's laptop")).assertDoesNotExist()
        assertEquals(1, core.previewCalls)
        assertSame(invitation, core.previewed)
        assertNull(core.joined)
        compose.onNodeWithText("Join").performScrollTo().assertIsEnabled().performClick()
        compose.waitForIdle()
        val joined = checkNotNull(core.joined) { "Join did not reach the core" }
        // The same array instance the core previewed: never re-read, copied or rebuilt.
        assertSame(invitation, joined.first)
        assertSame(core.previewed, joined.first)
        assertEquals("Pixel test", joined.second)
        assertEquals(1, core.joinCalls)
        assertEquals(1, core.previewCalls)
    }

    @Test fun coreExpiredFlagDisablesJoin() {
        val invitation = "filament-invite:v2:expired".toByteArray()
        val core = InvitationCore(InvitationPreviewResult.Previewed(preview(expired = true)))
        review(core, invitation) { bytes, name -> runBlocking { core.joinInvitation(bytes, name) } }
        compose.onNodeWithTag("invitation-preview").performScrollTo().assertExists()
        compose.onNodeWithText(JoinStrings.ended(whenWords(1_893_456_000L), "Ada's laptop")).performScrollTo().assertExists()
        // Spec 6.1: an ended invitation has no Join button at all.
        compose.onNodeWithText("Join").assertDoesNotExist()
        compose.waitForIdle()
        assertSame(invitation, core.previewed)
        assertNull(core.joined)
        assertEquals(0, core.joinCalls)
    }

    @Test fun corePreviewErrorIsShownVerbatimAndJoinStaysDisabled() {
        val invitation = "not an invitation".toByteArray()
        val core = InvitationCore(InvitationPreviewResult.Failed(
            CoreResult.Failure(CoreErrorKind.INVALID_INPUT, "invitation: unrecognised prefix")))
        review(core, invitation) { bytes, name -> runBlocking { core.joinInvitation(bytes, name) } }
        compose.onNodeWithText(JoinStrings.PREVIEW_FAILED).performScrollTo().assertExists()
        compose.onNodeWithText("invitation: unrecognised prefix").performScrollTo().assertExists()
        compose.onNodeWithTag("invitation-preview").assertDoesNotExist()
        compose.onNodeWithText("Join").performScrollTo().assertIsNotEnabled().performClick()
        compose.waitForIdle()
        assertSame(invitation, core.previewed)
        assertNull(core.joined)
        assertEquals(0, core.joinCalls)
    }

    @Test fun blankIdentityOffersSetupInsteadOfDevices() {
        open(CoreStatus(identityLoaded = false))
        compose.onNodeWithText("Your devices,\nwith no account.").assertExists()
        compose.onNodeWithText("Set up this phone as my first device").assertExists()
        compose.onNodeWithText("Your devices").assertDoesNotExist()
    }

    @Test fun joinedDeviceWithoutOwnerFingerprintIsDistinct() {
        val peer = CoreDevice("peer-key", "Stored laptop", null, null,
            "Stored facts only, not remote acknowledgment.", false, false,
            relationship = CoreRelationship.PAIRED)
        open(CoreStatus(identityLoaded = true, fingerprint = null, engineLinked = true, devices = listOf(peer)))
        compose.onNodeWithText(RoleStrings.JOINED_NO_KEY).assertExists()
        compose.onNodeWithContentDescription("Actions").performClick()
        compose.onNodeWithText("Change settings").performClick()
        compose.onNodeWithText(RoleStrings.SETTING_JOINED).assertExists()
    }

    // The owner's Pixel: joined through another device, with its chip key registered as an owner key.
    @Test fun joinedPhoneWithAChipOwnerKeySaysItHoldsOne() {
        open(OwnerKeyCore(joinedStatus(), CoreOwnerKeyState.READY))
        compose.waitUntil(5_000) { compose.onAllNodesWithText(RoleStrings.JOINED_KEY).fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithText(RoleStrings.JOINED_NO_KEY).assertDoesNotExist()
        compose.onNodeWithContentDescription("Actions").performClick()
        compose.onNodeWithText("Connect a device or share access").performClick()
        // No dead button: one row says this phone approves, and where codes are made.
        compose.onNodeWithText(ConnectStrings.SHOW).assertDoesNotExist()
        compose.onNodeWithText(ConnectStrings.APPROVE_TITLE).performScrollTo().assertExists()
        compose.onNodeWithText(ConnectStrings.WHY_APPROVE).performScrollTo().assertExists()
    }

    @Test fun joinedPhoneWithoutAnOwnerKeyOffersToSetOneUp() {
        open(OwnerKeyCore(joinedStatus(), CoreOwnerKeyState.NOT_SET_UP))
        compose.waitUntil(5_000) { compose.onAllNodesWithText(RoleStrings.JOINED_NO_KEY).fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithContentDescription("Actions").performClick()
        compose.onNodeWithText("Connect a device or share access").performClick()
        compose.onNodeWithText(ConnectStrings.SHOW).assertDoesNotExist()
        compose.onNodeWithText(ConnectStrings.WHY_JOINED).performScrollTo().assertExists()
        compose.onNodeWithText(ConnectStrings.SET_UP_KEY).performScrollTo().assertExists()
    }

    @Test fun anOwnerPhoneWithCodesShowsTheWholeQuestion() {
        open(OwnerKeyCore(deviceStatus(), CoreOwnerKeyState.NOT_SET_UP, invite = true))
        compose.onNodeWithContentDescription("Actions").performClick()
        compose.onNodeWithText("Connect a device or share access").performClick()
        compose.onNodeWithTag("why-no-code").assertDoesNotExist()
        compose.onNodeWithText(ConnectStrings.SHOW).performScrollTo().assertIsEnabled().performClick()
        compose.onNodeWithText(ConnectStrings.WHOSE).assertExists()
        compose.onNodeWithText(ConnectStrings.THEIRS).performClick()
        compose.onNodeWithText(ConnectStrings.UNTIL).assertExists()
    }

    /** Every way in to join this phone lands on the one field, never anything older. */
    @Test fun everyJoinEntryPointLandsOnTheOneField() {
        fun landed() {
            compose.onNodeWithTag("join-field").assertExists()
            compose.onNodeWithText("A code", substring = false).assertDoesNotExist()
            compose.onNodeWithText("For your reference only", substring = true).assertDoesNotExist()
        }
        // First run.
        val fresh = OwnerKeyCore(CoreStatus(statusLoaded = true), CoreOwnerKeyState.NO_MESH)
        compose.setContent { TunlionTheme { TunlionApp(fresh, false, {}, {}, {}) } }
        compose.onNodeWithText(OnboardingStrings.JOIN).performScrollTo().performClick()
        landed()
        // First run, then Set up, then "I already have a code".
        compose.onNodeWithContentDescription("Back").performClick()
        compose.onNodeWithText(OnboardingStrings.SETUP).performScrollTo().performClick()
        compose.onNodeWithText(OnboardingStrings.HAVE_CODE).performScrollTo().performClick()
        landed()
    }

    @Test fun joinedPhoneMenuEntriesLandOnTheOneField() {
        open(OwnerKeyCore(joinedStatus(), CoreOwnerKeyState.READY))
        compose.onNodeWithContentDescription("Actions").performClick()
        compose.onNodeWithText("I have a code or an invitation").performClick()
        compose.onNodeWithTag("join-field").assertExists()
        compose.onNodeWithContentDescription("Back").performClick()
        compose.onNodeWithContentDescription("Actions").performClick()
        compose.onNodeWithText("Connect a device or share access").performClick()
        compose.onNodeWithTag("join-field").assertExists()
    }

    @Test fun anOpenedInvitationFileLandsOnTheOneField() {
        val core = InvitationCore(InvitationPreviewResult.Previewed(preview(expired = false)))
        compose.setContent { TunlionTheme { TunlionApp(core, false, {}, {}, {}, openedInvitation = "filament-invite:v2:x".toByteArray()) } }
        compose.onNodeWithText(OnboardingStrings.JOIN).performScrollTo().performClick()
        compose.onNodeWithTag("join-field").assertExists()
        compose.onNodeWithTag("invitation-preview").assertExists()
    }

    @Test fun unknownRemotePermissionDoesNotBecomeSendAuthority() {
        val peer = CoreDevice("peer-key", "Stored laptop", null, null,
            "Stored facts only, not remote acknowledgment.", false, false,
            relationship = CoreRelationship.PAIRED,
            actions = listOf(CoreAction(CoreActionKind.SEND, CoreAccessState.UNKNOWN, "Remote receiver authorization is not observed")))
        open(CoreStatus(identityLoaded = true, fingerprint = "12345678", engineLinked = true, devices = listOf(peer)))
        compose.onNodeWithText("Stored laptop").performClick()
        compose.onNodeWithText("Details").performScrollTo().performClick()
        compose.onNodeWithText("No action is confirmed effective by this snapshot.").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("UNKNOWN").assertExists()
        // The action row is tagged: the same label also appears in the revoke
        // list, and a text-only selector would be ambiguous.
        compose.onNodeWithTag("policy-SEND").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Send files to this device").assertExists()
        compose.onNodeWithText("Send a file").assertDoesNotExist()
        compose.onNodeWithText("Not reached yet").assertExists()
        compose.onNodeWithText("Try sending a file").performScrollTo().performClick()
        compose.onNodeWithText("Try sending to Stored laptop").assertExists()
        compose.onNodeWithText("Remote permission is unknown, not granted. The receiver will decide whether to accept this attempt.").assertExists()
        compose.onNodeWithText("Try sending files").performScrollTo().assertIsNotEnabled()
    }

    @Test fun detailsNeverShowTheFullDeviceKey() {
        // A fake key shaped like a real one (64 hex chars), never a real secret:
        // the device page must not put it in front of a person, folded or not.
        val key = "ab".repeat(32)
        val peer = CoreDevice("peer-key", "Stored laptop", null, null,
            "Stored facts only, not remote acknowledgment.", false, false,
            relationship = CoreRelationship.PAIRED,
            actions = listOf(
                CoreAction(CoreActionKind.SEND, CoreAccessState.UNKNOWN, "Remote receiver authorization is not observed")))
        val policy = CoreDevicePolicy(
            name = peer.name, deviceKey = key, relationship = CoreRelationship.PAIRED,
            expires = null, revoked = false,
            enrollment = CoreEnrollment(CoreEnrollmentKind.PAIRED, emptyList(), null),
            delivery = CoreDelivery(CoreDeliveryKind.NOT_TRACKED, null),
            actions = listOf(CoreActionPolicy(CoreActionKind.SEND, CoreAccessState.UNKNOWN,
                CorePolicySource.RECORD, "Remote receiver authorization is not observed")),
        )
        open(DeviceCore(deviceStatus(peer), mapOf("Stored laptop" to policy)))
        compose.onNodeWithText("Stored laptop").performClick()
        compose.onNodeWithText("Details").performScrollTo().performClick()
        compose.onAllNodesWithText(key, substring = true).assertCountEquals(0)
    }

    @Test fun deviceListShowsRelationshipAndEveryActionState() {
        val peer = CoreDevice("peer-key", "Stored laptop", null, null,
            "Stored facts only, not remote acknowledgment.", false, false,
            relationship = CoreRelationship.FLEET,
            revoked = true,
            actions = listOf(
                CoreAction(CoreActionKind.SEND, CoreAccessState.UNKNOWN, "Remote receiver authorization is not observed"),
                CoreAction(CoreActionKind.RECEIVE_INBOX, CoreAccessState.BLOCKED, "Device access is revoked on this receiver"),
                CoreAction(CoreActionKind.TERMINAL, CoreAccessState.UNSUPPORTED, "This core profile does not serve terminals"),
                CoreAction(CoreActionKind.FOLDER, CoreAccessState.PENDING, "Waiting for a core fact"),
            ))
        open(CoreStatus(identityLoaded = true, fingerprint = "12345678", engineLinked = true, devices = listOf(peer)))
        compose.onNodeWithText("cut off").assertExists()
        compose.onNodeWithText("Stored laptop").performClick()
        compose.onNodeWithText("Details").performScrollTo().performClick()
        compose.onNodeWithText("A stored relationship or recorded grant is not proof that an action currently works. This snapshot does not probe the remote device.").performScrollTo().assertExists()
        compose.onNodeWithText("PENDING").performScrollTo().assertExists()
        compose.onNodeWithText("BLOCKED").performScrollTo().assertExists()
        compose.onNodeWithText("UNKNOWN").performScrollTo().assertExists()
        compose.onNodeWithText("UNAVAILABLE").performScrollTo().assertExists()
        // The removal actions are wired to the core now: both are offered.
        compose.onNodeWithText("Cut this device off…").performScrollTo().assertIsEnabled()
        compose.onNodeWithText("Forget this device…").performScrollTo().assertIsEnabled()
    }

    @Test fun pendingChipIsItsOwnStateAndNeverRenderedAsAvailable() {
        val peer = CoreDevice("peer-key", "Stored laptop", null, null,
            "Stored facts only, not remote acknowledgment.", false, false,
            relationship = CoreRelationship.PAIRED,
            actions = listOf(
                CoreAction(CoreActionKind.SEND, CoreAccessState.PENDING, "Granted on this phone; the peer has not acknowledged delivery"),
            ))
        val policy = CoreDevicePolicy(
            name = peer.name, deviceKey = peer.id, relationship = CoreRelationship.PAIRED,
            expires = null, revoked = false,
            enrollment = CoreEnrollment(CoreEnrollmentKind.PAIRED, emptyList(), null),
            delivery = CoreDelivery(CoreDeliveryKind.PENDING, null),
            actions = listOf(CoreActionPolicy(CoreActionKind.SEND, CoreAccessState.PENDING,
                CorePolicySource.GRANT_STORE, "Granted on this phone; the peer has not acknowledged delivery")),
        )
        open(DeviceCore(deviceStatus(peer), mapOf("Stored laptop" to policy)))
        compose.onNodeWithText("Stored laptop").performScrollTo().performClick()
        compose.onNodeWithText("Details").performScrollTo().performClick()
        compose.onNodeWithText("PENDING").performScrollTo().assertExists()
        compose.onNodeWithText("Waiting for delivery: a grant or invitation ceiling is recorded on this phone, but delivery and live access are not confirmed. Pending is never working access.").performScrollTo().assertExists()
        // The core's reason is the authority and is shown verbatim.
        compose.onNodeWithText("Granted on this phone; the peer has not acknowledged delivery").performScrollTo().assertExists()
        compose.onNodeWithText("From a capability recorded on this phone").performScrollTo().assertExists()
        // Pending is exactly one chip, and it is not the effective chip.
        compose.onAllNodesWithText("Pending").assertCountEquals(1)
        compose.onNodeWithText("Available").assertDoesNotExist()
        compose.onNodeWithText("EFFECTIVE").assertDoesNotExist()
        // A pending send is not a working send: no send button, no attempt copy.
        compose.onNodeWithText("Send a file").assertDoesNotExist()
        compose.onNodeWithText("Sending is not available for this device in the current core snapshot. The reason above is the core's own fact, not a client guess.").performScrollTo().assertExists()
    }

    @Test fun forgetAsksForConfirmationAndShowsTheCoreReceipt() {
        val peer = CoreDevice("peer-key", "Stored laptop", null, null,
            "Stored facts only, not remote acknowledgment.", false, false,
            relationship = CoreRelationship.PAIRED)
        val core = DeviceCore(deviceStatus(peer), mapOf("Stored laptop" to policyOf(peer)))
        open(core)
        compose.onNodeWithText("Stored laptop").performScrollTo().performClick()
        compose.onNodeWithText("Details").performScrollTo().performClick()
        compose.onNodeWithText("Forget this device…").performScrollTo().performClick()
        // Nothing is called before the person confirms.
        assertNull("Forget must not run before confirmation", core.forgotten)
        compose.onNodeWithText("Forget Stored laptop?").assertExists()
        compose.onNodeWithText("This phone removes the stored device record and writes a key block that refuses the old device key. The device is not contacted and nothing is removed on it. This cannot be undone from this phone.").assertExists()
        compose.onNodeWithText("Forget").performClick()
        compose.waitForIdle()
        assertEquals("Stored laptop", core.forgotten)
        compose.onNodeWithText("Forgotten on this phone.").performScrollTo().assertExists()
        compose.onNodeWithText("The device record was removed from this phone.").performScrollTo().assertExists()
        compose.onNodeWithText("This phone wrote its own stores only. The device was not contacted and has not acknowledged anything.").performScrollTo().assertExists()
        compose.onNodeWithText("Lift the key block for Stored laptop").performScrollTo().assertExists()
    }

    @Test fun cutOffConfirmationNamesTheKeptRecordAndDoesNotCallForget() {
        val peer = CoreDevice("peer-key", "Rented phone", null, null,
            "Stored facts only, not remote acknowledgment.", false, false,
            relationship = CoreRelationship.FLEET)
        val core = DeviceCore(deviceStatus(peer), mapOf("Rented phone" to policyOf(peer)))
        open(core)
        compose.onNodeWithText("Rented phone").performScrollTo().performClick()
        compose.onNodeWithText("Details").performScrollTo().performClick()
        compose.onNodeWithText("Cut this device off…").performScrollTo().performClick()
        assertNull(core.forgotten)
        compose.onNodeWithText("Cut off Rented phone?").assertExists()
        compose.onNodeWithText("This phone keeps the record and marks the device revoked. The device is refused when it next checks in. An active session is not ended by this call.").assertExists()
        compose.onNodeWithText("Cut off").performClick()
        compose.waitForIdle()
        assertEquals("Rented phone", core.cutOff)
        assertNull("Cut off must not use the forget call", core.forgotten)
        compose.onNodeWithText("Cut off on this phone.").performScrollTo().assertExists()
        compose.onNodeWithText("The device record was kept on this phone and marked revoked.").performScrollTo().assertExists()
    }

    @Test fun effectiveCoreActionIsRenderedOnlyWhenCoreReportsIt() {
        val peer = CoreDevice("peer-key", "Stored laptop", null, null,
            "Stored facts only, not remote acknowledgment.", true, false,
            relationship = CoreRelationship.FLEET,
            actions = listOf(
                CoreAction(CoreActionKind.SEND, CoreAccessState.AVAILABLE, "Authenticated link and receiver grant"),
                CoreAction(CoreActionKind.RECEIVE_INBOX, CoreAccessState.UNKNOWN, "Authenticated link facts are not available here"),
            ))
        open(CoreStatus(identityLoaded = true, fingerprint = "12345678", engineLinked = true, devices = listOf(peer)))
        // Home's row names the device only; what works with it is on its page (the redesign).
        compose.onNodeWithText("Stored laptop").performClick()
        compose.onNodeWithText("Details").performScrollTo().performClick()
        compose.onNodeWithText("EFFECTIVE").performScrollTo().assertExists()
        compose.onNodeWithText("Send a file").assertExists()
        compose.onNodeWithText("Try sending a file").assertDoesNotExist()
    }

    @Test fun sendResultShowsOnlyReceiverAcknowledgedDelivery() {
        open(CoreStatus(identityLoaded = true, fingerprint = "12345678", engineLinked = true,
            lastSend = CoreSendReport(listOf(
                CoreSentFile("sent.txt", true, "sent.1.txt"),
                CoreSentFile("lost.txt", false, null),
            ))))
        compose.onAllNodesWithText("Files")[0].performClick()
        compose.onNodeWithText("LAST SEND RESULT").performScrollTo().assertExists()
        compose.onNodeWithText("Code transfer").performScrollTo().assertExists()
        compose.onNodeWithText("Receiver acknowledged delivery · stored as sent.1.txt").performScrollTo().assertExists()
        compose.onNodeWithText("Receiver did not acknowledge delivery").performScrollTo().assertExists()
    }
}

/**
 * The UI tests never invent core facts: every operation they do not exercise
 * fails loudly. Policy and receipts come from the test fixture below.
 */
private abstract class FakeCore : TunlionCore {
    abstract override fun status(): CoreStatus
    override suspend fun refresh() = status()
    protected fun unsupported(): Nothing = error("This UI test must not call a core operation")
    override suspend fun prepareIdentity(): String = unsupported()
    override suspend fun confirmIdentity(phrase: String): CoreResult = unsupported()
    override fun discardIdentity() = Unit
    override suspend fun start(): CoreResult = unsupported()
    override suspend fun stop(): CoreResult = unsupported()
    override suspend fun joinCode(code: String, name: String, joinAs: JoinAs?): CoreJoinOutcome = unsupported()
    override suspend fun receiveCode(code: String): CoreResult = unsupported()
    override suspend fun previewInvitation(bytes: ByteArray): InvitationPreviewResult = unsupported()
    override suspend fun joinInvitation(bytes: ByteArray, name: String): CoreJoinOutcome = unsupported()
    override suspend fun answerOwner(devicePub: String, yes: Boolean): CoreOwnerAnswer = unsupported()
    override suspend fun devicePolicy(name: String): CoreDevicePolicyResult = unsupported()
    override suspend fun forgetDevice(name: String): CoreRemovalResult = unsupported()
    override suspend fun cutOffDevice(name: String): CoreRemovalResult = unsupported()
    override suspend fun restoreDevice(name: String): CoreRemovalResult = unsupported()
    override suspend fun grantCapability(device: String, action: CoreActionKind): CoreCapabilityResult = unsupported()
    override suspend fun revokeCapability(device: String, action: CoreActionKind): CoreCapabilityResult = unsupported()
    override suspend fun sendFiles(deviceId: String?, files: List<Uri>, onCode: (String) -> Unit): CoreResult = unsupported()
}

private fun joinedStatus() = CoreStatus(statusLoaded = true, identityLoaded = true, fingerprint = null,
    membership = CoreMembership.JOINED, engineLinked = true, deviceName = "Pixel test")

/** A snapshot plus the core's owner-key word, and whether this phone can make codes. */
private class OwnerKeyCore(private val snapshot: CoreStatus, private val key: CoreOwnerKeyState,
    private val invite: Boolean = false) : FakeCore() {
    override fun status() = snapshot.copy(statusLoaded = true)
    override suspend fun ownerKey() = key
    override val canInvite: Boolean get() = invite
}

private class SnapshotCore(private val snapshot: CoreStatus) : FakeCore() {
    override fun status() = snapshot
    override suspend fun refresh() = snapshot
    override suspend fun devicePolicy(name: String): CoreDevicePolicyResult {
        val device = snapshot.devices.firstOrNull { it.name == name }
            ?: return CoreDevicePolicyResult.Failed(CoreResult.Failure(CoreErrorKind.UNKNOWN_DEVICE, "no known device named '$name'"))
        return CoreDevicePolicyResult.Loaded(policyOf(device))
    }
}

/** A device screen backed by one policy snapshot, recording the typed calls it receives. */
private class DeviceCore(private val snapshot: CoreStatus, private val policies: Map<String, CoreDevicePolicy>) : FakeCore() {
    var forgotten: String? = null
    var cutOff: String? = null
    var restored: String? = null
    var revoked: Pair<String, CoreActionKind>? = null
    var revokeResult: CoreCapabilityResult? = null
    override fun status() = snapshot
    override suspend fun refresh() = snapshot
    override suspend fun devicePolicy(name: String): CoreDevicePolicyResult =
        policies[name]?.let { CoreDevicePolicyResult.Loaded(it) }
            ?: CoreDevicePolicyResult.Failed(CoreResult.Failure(CoreErrorKind.UNKNOWN_DEVICE, "no known device named '$name'"))
    override suspend fun forgetDevice(name: String): CoreRemovalResult {
        forgotten = name
        return CoreRemovalResult.Removed(receipt(CoreRemovalMode.FORGET, name))
    }
    override suspend fun cutOffDevice(name: String): CoreRemovalResult {
        cutOff = name
        return CoreRemovalResult.Removed(receipt(CoreRemovalMode.CUT_OFF, name))
    }
    override suspend fun restoreDevice(name: String): CoreRemovalResult {
        restored = name
        return CoreRemovalResult.Removed(receipt(CoreRemovalMode.RESTORE, name))
    }
    override suspend fun revokeCapability(device: String, action: CoreActionKind): CoreCapabilityResult {
        revoked = device to action
        return revokeResult ?: CoreCapabilityResult.Edited(CoreCapabilityReceipt(action, "transfer",
            CoreCapabilityOutcome.APPLIED, false, null, emptyList()))
    }
}

/** The projection the adapter builds from one device's core policy. */
internal fun policyOf(device: CoreDevice) = CoreDevicePolicy(
    name = device.name,
    deviceKey = device.id.takeUnless { it.startsWith("name:") },
    relationship = device.relationship,
    expires = null,
    revoked = device.revoked,
    enrollment = CoreEnrollment(CoreEnrollmentKind.PAIRED, emptyList(), null),
    delivery = CoreDelivery(CoreDeliveryKind.NOT_TRACKED, null),
    actions = device.actions.map {
        CoreActionPolicy(it.kind, it.state, CorePolicySource.RECORD, it.reason)
    },
)

private fun receipt(mode: CoreRemovalMode, name: String) = when (mode) {
    CoreRemovalMode.FORGET -> CoreRemovalReceipt(mode, name, "device-key", 1_900_000_000L, true,
        CoreSessionsSummary.ENDS_ON_RECHECK, true, true, emptyList())
    CoreRemovalMode.CUT_OFF -> CoreRemovalReceipt(mode, name, "device-key", null, false,
        CoreSessionsSummary.ENDS_ON_RECHECK, true, false, emptyList())
    CoreRemovalMode.RESTORE -> CoreRemovalReceipt(mode, name, "device-key", null, false,
        CoreSessionsSummary.NOT_TOUCHED, true, false, emptyList())
}

/** Returns a fixed core preview and records the exact arrays it is handed. */
private class MineKeyCore : FakeCore() {
    var asked: JoinAs? = null
    override val canJoinWithKey: Boolean get() = true
    override val joinAsChoice: Boolean get() = true
    override fun status() = CoreStatus(statusLoaded = true, identityLoaded = true, fingerprint = "12345678",
        engineLinked = true, enrollmentSupported = true, deviceName = "Pixel test")
    override suspend fun refresh() = status()
    override suspend fun joinWithKey(key: ByteArray, name: String, joinAs: JoinAs?): CoreJoinOutcome {
        asked = joinAs
        key.fill(0)
        return CoreJoinOutcome.AwaitingApproval("00".repeat(32), CoreJoinApproval(57, "a0533b3a", 0L, CoreApprovalState.WAITING,
            "Waiting for your approval. On one of your devices, approve a0533b3a with the number 57:  tunlion requests"))
    }
}

private class KeyCore : FakeCore() {
    var joined: Pair<String, String>? = null
    var wiped = false
    override val canJoinWithKey: Boolean get() = true
    override fun status() = CoreStatus(statusLoaded = true, identityLoaded = true, fingerprint = "12345678",
        engineLinked = true, enrollmentSupported = true, deviceName = "Pixel test")
    override suspend fun refresh() = status()
    override suspend fun joinWithKey(key: ByteArray, name: String): CoreJoinOutcome {
        joined = String(key, Charsets.UTF_8) to name
        // The native core wipes the array; the UI must not hold another copy it would need.
        key.fill(0); wiped = true
        return CoreJoinOutcome.Joined(ownerConsent = null, devicePub = "00".repeat(32))
    }
}

private class InvitationCore(private val result: InvitationPreviewResult) : FakeCore() {
    var previewCalls = 0
    var previewed: ByteArray? = null
    var joinCalls = 0
    var joined: Pair<ByteArray, String>? = null
    override fun status() = CoreStatus(statusLoaded = true, enrollmentSupported = true)
    override suspend fun refresh() = status()
    override suspend fun previewInvitation(bytes: ByteArray): InvitationPreviewResult {
        previewCalls += 1
        previewed = bytes
        return result
    }
    override suspend fun joinInvitation(bytes: ByteArray, name: String): CoreJoinOutcome {
        joinCalls += 1
        joined = bytes to name
        return CoreJoinOutcome.Joined(ownerConsent = null, devicePub = "00".repeat(32))
    }
}
