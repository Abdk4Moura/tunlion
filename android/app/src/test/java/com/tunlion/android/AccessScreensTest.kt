package com.tunlion.android

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import kotlinx.coroutines.CompletableDeferred
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowLooper

/** The access screens' behaviour over the contract's fixtures: what is shown, and what is asked of the core when. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w411dp-h914dp-420dpi")
class AccessScreensTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    private fun f(n: String) = AccessJsonTest.fixture(n)

    /** The fixtures as the core's answers; every preview and change recorded; a preview held until released. */
    private class FixtureCore(val refusal: String? = null, private val d: DemoCore = DemoCore()) : TunlionCore by d {
        val previews = mutableListOf<AccessChange>()
        val applied = mutableListOf<AccessChange>()
        var hold: CompletableDeferred<Unit>? = null
        var previewJson = AccessJsonTest.fixture("preview-grant.json")
        override suspend fun accessRules() = AccessJsonTest.fixture("rules.json")
        override suspend fun accessGroups() = AccessJsonTest.fixture("groups.json")
        override suspend fun accessLastRefusal() = refusal
        override suspend fun accessPreview(change: AccessChange): String {
            previews += change; hold?.await()
            return when (change) { is AccessChange.GroupAdd -> AccessJsonTest.fixture("preview-group-add.json")
                is AccessChange.GroupRemove -> AccessJsonTest.fixture("preview-group-remove.json"); else -> previewJson }
        }
        var applyHold: CompletableDeferred<Unit>? = null
        override suspend fun accessApply(change: AccessChange): String { applied += change; applyHold?.await(); return """{"ok":true}""" }
    }

    private fun settle() { repeat(6) { compose.mainClock.advanceTimeBy(200); ShadowLooper.idleMainLooper() }; compose.waitForIdle() }

    private fun show(content: @androidx.compose.runtime.Composable () -> Unit) {
        compose.setContent { TlTheme { Column { content() } } }
        settle()
    }

    @Test fun aRowExpandsToExactlyWhoAndWhatItMatchesNow() {
        show { RulesScreen(FixtureCore(), onGroups = {}) }
        compose.onNodeWithText("@all · 10").assertDoesNotExist()
        compose.onNodeWithText("everyone may open a shell on servers", substring = true).performClick(); settle()
        // Each side by name, every device it matches now; the one a never cuts is struck and said so.
        compose.onNodeWithText("@all · 10").assertExists()
        for (d in listOf("build-1", "dovm", "jane", "mac", "pixel", "pop-os", "web-1", "web-2", "work-macbook-pro"))
            compose.onAllNodesWithText(d).assertCountEquals(if (d == "build-1" || d == "dovm") 2 else 1)
        compose.onNodeWithContentDescription("guest-ipad, cut by a never rule").assertExists()
        compose.onNodeWithText("On · 2").assertExists()
        compose.onNodeWithText("Cut for guest-ipad: a never rule wins over this grant.").assertExists()
    }

    @Test fun aGrantCutByANeverSaysExceptAndANeverWinsOverEveryGrant() {
        show { RulesScreen(FixtureCore(), onGroups = {}) }
        compose.onNodeWithText("except guests (never)").assertExists()
        compose.onNodeWithText(AccessWords.WINS).assertExists()
        compose.onNodeWithText("Who can do what · 5 rules", ignoreCase = true).assertExists()
    }

    @Test fun aQueuedRuleIsShownQueuedWithTheOneActionThatConfirmsIt() {
        val core = FixtureCore()
        show { RulesScreen(core, onGroups = {}) }
        compose.onNodeWithText(AccessWords.QUEUED).assertExists()
        // Confirm is on the row itself: no expand stands between a queued rule and its one action.
        compose.onNodeWithText(AccessWords.CONFIRM).performClick(); settle()
        assertTrue(core.applied.single() is AccessChange.Confirm)
    }

    @Test fun aChangeWaitingOnTheFingerprintSaysSoUntilTheCoreAnswers() {
        val core = FixtureCore().apply { applyHold = CompletableDeferred() }
        show { RulesScreen(core, onGroups = {}) }
        compose.onNodeWithText(AccessWords.CONFIRM).performClick(); settle()
        compose.onNodeWithText(AccessWords.SIGNING).assertExists()
        core.applyHold!!.complete(Unit); settle()
        compose.onNodeWithText(AccessWords.SIGNING).assertDoesNotExist()
        compose.onNodeWithText("Confirmed:", substring = true).assertExists()
    }

    @Test fun endsAreWordedByTheCoresClockNotThePhones() {
        show { RulesScreen(FixtureCore(), onGroups = {}) }
        compose.onNodeWithText("3 h 25 min left", substring = true).assertExists()
    }

    @Test fun anAllowanceUnderANeverShowsWithEndNow() {
        val core = object : TunlionCore by FixtureCore() {
            val applied = mutableListOf<AccessChange>()
            override suspend fun accessRules() = """{"ok":true,"now":1796394900,"rules":[{"name":"n1","kind":"never","who":{"type":"all"},"verb":"shell",
                "on":{"type":"device","name":"dovm","key":"${"d".repeat(64)}"},"until":null,"who_matches":["mac"],"on_matches":["dovm"],"overridden_by":[],
                "sentence":"everyone, including paired people, never opens a shell on dovm","signed_by":"mac","state":"counts",
                "allowances":[{"name":"a1","device":"dovm","subject":"pop-os","verb":"shell","until":1796398500,"signed_by":"mac"}]}]}"""
            override suspend fun accessApply(change: AccessChange): String { applied += change; return """{"ok":true}""" }
        }
        show { RulesScreen(core, onGroups = {}) }
        compose.onNodeWithText("everyone, including paired people, never opens a shell on dovm").assertExists()
        compose.onNodeWithText("allowed anyway for pop-os on dovm until", substring = true).assertExists()
        compose.onNodeWithContentDescription("End now: pop-os allowed anyway on dovm").performClick(); settle()
        assertEquals(AccessChange.Revoke("a1"), core.applied.single())
    }

    @Test fun aRuleWithAnEndOffersExtendAndEndNow() {
        val core = FixtureCore()
        show { RulesScreen(core, onGroups = {}, now = { 1796394900L }) }
        compose.onNodeWithText("laptops may open folders on dovm", substring = true).performClick(); settle()
        compose.onNodeWithText("End now").performClick(); settle()
        assertTrue(core.applied.single() is AccessChange.Revoke)
    }

    @Test fun theComposerShowsTheEffectBeforeSaveAndSaveWaitsForIt() {
        val core = FixtureCore().apply { hold = CompletableDeferred() }
        show {
            val data = rememberAccess(core)
            if (data.loaded) ComposerSheet(core, data, RuleDraft(), 1796394900L, onDismiss = {}, onSaved = {})
        }
        compose.onNodeWithText(AccessWords.CONFIRM).assertIsNotEnabled()
        compose.onNodeWithContentDescription("Choose Who", useUnmergedTree = true).assertDoesNotExist()
        compose.onNodeWithContentDescription("Who: not chosen").performClick(); settle()
        // Each pick opens the next blank: who, then what, then where.
        compose.onNodeWithText("@all").performClick(); settle()
        compose.onNodeWithText("open a shell").performClick(); settle()
        compose.onNodeWithText("servers").performClick(); settle()
        compose.onNodeWithText("Working out the effect…").assertExists()
        compose.onNodeWithText(AccessWords.CONFIRM).assertIsNotEnabled()
        assertTrue("nothing is made before the preview", core.applied.isEmpty())
        core.hold!!.complete(Unit); settle()
        compose.onNodeWithText("mac, pixel, pop-os gain open a shell on build-1, dovm.").assertExists()
        compose.onNodeWithText(AccessWords.CONFIRM).assertIsEnabled().performClick(); settle()
        assertEquals(AccessChange.Rule("grant", AccessSelector.ALL, "shell", AccessSelector("group", "servers"), null), core.applied.single())
        assertEquals(core.previews.last(), core.applied.single())
    }

    @Test fun aRefusedActionLinksToItsRule() {
        show { RulesScreen(FixtureCore(refusal = f("refused.json")), onGroups = {}) }
        compose.onNodeWithText(AccessWords.REFUSED).assertExists()
        compose.onNodeWithText("Cuts: everyone may open a shell on servers, for guest-ipad.").assertDoesNotExist()
        compose.onNodeWithText("View rule").performClick(); settle()
        compose.onNodeWithText("Cuts: everyone may open a shell on servers, for guest-ipad.").assertExists()
    }

    @Test fun aRefusalWithNoRuleOffersAddARulePrefilled() {
        show { RulesScreen(FixtureCore(refusal = """{"ok":false,"error":{"code":"denied","exit":4,"message":"No rule lets pixel open a shell on dovm.","rule":null}}"""), onGroups = {}) }
        compose.onNodeWithText("View rule").assertDoesNotExist()
        compose.onAllNodesWithText(AccessWords.ADD).onFirst().performClick(); settle()
        compose.onNodeWithText(AccessWords.NEW).assertExists()
    }

    @Test fun movingADeviceBetweenGroupsShowsTheEffectFirst() {
        val core = FixtureCore()
        show { DeviceAccessSection(core, "build-1", now = { 1796394900L }) }
        compose.onNodeWithText(AccessWords.OTHERS, ignoreCase = true).assertExists()
        compose.onNodeWithText("From: guests never open a shell on servers").assertExists()
        compose.onNodeWithContentDescription("Remove from servers").performClick(); settle()
        compose.onNodeWithText(AccessWords.PREVIEW, ignoreCase = true).assertExists()
        compose.onNodeWithText("If removed from servers: build-1 joins @default. build-1 loses open a shell on build-1, dovm.").assertExists()
        assertTrue("previewed, not made", core.applied.isEmpty())
        compose.onNodeWithText(AccessWords.SAVE).performClick(); settle()
        assertEquals(AccessChange.GroupRemove("servers", "build-1"), core.applied.single())
    }

    @Test fun defaultIsReadOnlyAndSaysHowItIsComputed() {
        show { GroupsScreen(FixtureCore(), "@default") }
        compose.onNodeWithText(AccessWords.computedLine("@default")!!).assertExists()
        compose.onNodeWithText("+ Add device").assertDoesNotExist()
        compose.onNodeWithText("Remove").assertDoesNotExist()
        compose.onNodeWithText("servers").performClick(); settle()
        compose.onNodeWithText("+ Add device").assertExists()
        compose.onAllNodesWithText("Remove").assertCountEquals(2)
    }

    @Test fun createAGroupNamesItThenPreviewsItsFirstDevice() {
        val core = FixtureCore()
        show { GroupsScreen(core, "servers") }
        compose.onNodeWithText("+ Create a group").performClick(); settle()
        compose.onNodeWithContentDescription("Group name").performTextInput("@phones"); settle()
        compose.onNodeWithText("Names you make never start with @.").assertExists()
        compose.onNodeWithContentDescription("Group name").performTextClearance()
        compose.onNodeWithContentDescription("Group name").performTextInput("phones"); settle()
        compose.onAllNodesWithText("pixel").onLast().performClick(); settle()
        compose.onNodeWithText("Preview").performClick(); settle()
        assertEquals(AccessChange.GroupAdd("phones", "pixel"), core.previews.last())
        assertTrue(core.applied.isEmpty())
    }
}
