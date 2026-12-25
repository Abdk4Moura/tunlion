package com.tunlion.android

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import kotlinx.coroutines.CompletableDeferred
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowLooper

/** The composer over the contract's fixtures: written left to right, filtered, kinds checked, refusals in full. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w411dp-h914dp-420dpi")
class AccessComposerTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    /** groups.json plus a group of services, as the core reports one. */
    private val groupsWithServices = AccessJsonTest.fixture("groups.json").replaceFirst("\"groups\": [",
        "\"groups\": [{\"name\": \"web-services\", \"kind\": \"services\", \"members\": [\"jellyfin on nas\"], \"rules\": []},")

    private class Core(val groupsJson: String, val applyJson: String = """{"ok":true}""", private val d: DemoCore = DemoCore()) : TunlionCore by d {
        val previews = mutableListOf<AccessChange>()
        val applied = mutableListOf<AccessChange>()
        var hold: CompletableDeferred<Unit>? = null
        override suspend fun accessRules() = AccessJsonTest.fixture("rules.json")
        override suspend fun accessGroups() = groupsJson
        override suspend fun accessLastRefusal(): String? = null
        override suspend fun accessPreview(change: AccessChange): String { previews += change; hold?.await(); return AccessJsonTest.fixture("preview-grant.json") }
        override suspend fun accessApply(change: AccessChange): String { applied += change; return applyJson }
    }

    private fun settle() { repeat(6) { compose.mainClock.advanceTimeBy(200); ShadowLooper.idleMainLooper() }; compose.waitForIdle() }

    private var saved: String? = null

    private fun show(core: Core, start: RuleDraft = RuleDraft()) {
        compose.setContent { TlTheme { Column {
            val data = rememberAccess(core)
            if (data.loaded) ComposerSheet(core, data, start, AccessJsonTest.NOW, onDismiss = {}, onSaved = { saved = it })
        } } }
        settle()
    }

    @Test fun eachPickMovesToTheNextBlankSoTheRuleIsWrittenLeftToRight() {
        val core = Core(groupsWithServices).apply { hold = CompletableDeferred() }
        show(core)
        compose.onNodeWithText(AccessWords.CONFIRM).assertIsNotEnabled()
        compose.onNodeWithContentDescription("Who: not chosen").performClick(); settle()
        compose.onNodeWithText("@all").performClick(); settle()
        // What opened by itself, then On.
        compose.onNodeWithText("open a shell").performClick(); settle()
        compose.onNodeWithText("servers").performClick(); settle()
        compose.onNodeWithText("Working out the effect…").assertExists()
        compose.onNodeWithText(AccessWords.CONFIRM).assertIsNotEnabled()
        core.hold!!.complete(Unit); settle()
        compose.onNodeWithText("Gains").assertExists()
        compose.onNodeWithText("mac, pixel, pop-os gain open a shell on build-1, dovm.").assertExists()
        compose.onNodeWithText(AccessWords.CONFIRM).assertIsEnabled().performClick(); settle()
        assertEquals(AccessChange.Rule("grant", AccessSelector.ALL, "shell", AccessSelector("group", "servers"), null), core.applied.single())
        assertEquals("Saved: @all may open a shell on servers.", saved)
    }

    @Test fun typingFiltersTheListAndAStarMakesAPatternWithItsMatches() {
        show(Core(groupsWithServices))
        compose.onNodeWithContentDescription("Who: not chosen").performClick(); settle()
        compose.onNodeWithText("dovm").assertExists()
        compose.onNodeWithContentDescription("Find who").performTextInput("lap"); settle()
        compose.onNodeWithText("laptops").assertExists()
        compose.onNodeWithText("dovm").assertDoesNotExist()
        compose.onNodeWithContentDescription("Find who").performTextClearance()
        compose.onNodeWithContentDescription("Find who").performTextInput("web-*"); settle()
        compose.onNodeWithText("pattern · matches web-1, web-2, web-services").assertExists()
        compose.onNodeWithContentDescription("Use pattern web-*").performClick(); settle()
        compose.onNodeWithText("web-*").assertExists()
    }

    @Test fun aDeviceGroupAgainstServicesIsRefusedInASentenceBeforeAnyPreview() {
        val core = Core(groupsWithServices)
        show(core, RuleDraft(who = AccessSelector("group", "laptops"), verb = "shell", on = AccessSelector("group", "web-services")))
        compose.onNodeWithTag("clash", useUnmergedTree = true).assertTextEquals("web-services is a group of services, and open a shell needs devices. Pick devices, or choose connect.")
        compose.onNodeWithText(AccessWords.CONFIRM).assertIsNotEnabled()
        assertTrue("no preview for a rule that can't be made", core.previews.isEmpty())
        compose.onNodeWithContentDescription("What: open a shell").performClick(); settle()
        compose.onNodeWithText("connect").performClick(); settle()
        compose.onNodeWithTag("clash", useUnmergedTree = true).assertDoesNotExist()
    }

    @Test fun aRefusedSaveIsShownInFullAndNothingCloses() {
        val core = Core(groupsWithServices, applyJson = AccessJsonTest.fixture("refused.json"))
        show(core, RuleDraft(who = AccessSelector("group", "guests"), verb = "shell", on = AccessSelector("group", "servers")))
        compose.onNodeWithText(AccessWords.CONFIRM).performClick(); settle()
        compose.onNodeWithText("Not saved").assertExists()
        compose.onNodeWithText("Shell on build-1 was refused by rule: guests never open a shell on servers.").assertExists()
        compose.onNodeWithText("By rule: guests never open a shell on servers").assertExists()
        assertNull(saved)
    }
}
