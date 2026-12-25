package com.tunlion.android

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowLooper

/** The device view and group view over the fixtures: new group from a device, rule links, read-only sets. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w411dp-h914dp-420dpi")
class AccessGroupsDeviceTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    private class Core(private val d: DemoCore = DemoCore()) : TunlionCore by d {
        val previews = mutableListOf<AccessChange>()
        val applied = mutableListOf<AccessChange>()
        override suspend fun accessRules() = AccessJsonTest.fixture("rules.json")
        override suspend fun accessGroups() = AccessJsonTest.fixture("groups.json")
        override suspend fun accessLastRefusal(): String? = null
        override suspend fun accessPreview(change: AccessChange): String {
            previews += change
            return AccessJsonTest.fixture(if (change is AccessChange.GroupRemove) "preview-group-remove.json" else "preview-group-add.json")
        }
        var applyHold: kotlinx.coroutines.CompletableDeferred<Unit>? = null
        override suspend fun accessApply(change: AccessChange): String { applied += change; applyHold?.await(); return """{"ok":true}""" }
    }

    private fun settle() { repeat(6) { compose.mainClock.advanceTimeBy(200); ShadowLooper.idleMainLooper() }; compose.waitForIdle() }
    private fun show(content: @androidx.compose.runtime.Composable () -> Unit) { compose.setContent { TlTheme { Column { content() } } }; settle() }

    @Test fun aGroupChangeWaitingOnTheFingerprintSaysSo() {
        val core = Core().apply { applyHold = kotlinx.coroutines.CompletableDeferred() }
        show { GroupsScreen(core, start = "servers") }
        compose.onAllNodesWithText("Remove")[0].performClick(); settle()
        compose.onNodeWithText(AccessWords.SAVE).performClick(); settle()
        compose.onNodeWithText(AccessWords.SIGNING).assertExists()
        core.applyHold!!.complete(Unit); settle()
        compose.onNodeWithText(AccessWords.SIGNING).assertDoesNotExist()
        assertTrue(core.applied.single() is AccessChange.GroupRemove)
    }

    @Test fun aNewGroupFromTheDeviceViewPreviewsBeforeSaving() {
        val core = Core()
        show { DeviceAccessSection(core, "build-1", now = { 1796394900L }) }
        compose.onNodeWithText("+ group").performClick(); settle()
        compose.onNodeWithText("New group…").performClick(); settle()
        compose.onNodeWithContentDescription("Group name").performTextInput("racks"); settle()
        compose.onNodeWithText("A group is made when its first device goes in: build-1.").assertExists()
        compose.onNodeWithText("Preview").performClick(); settle()
        assertEquals(AccessChange.GroupAdd("racks", "build-1"), core.previews.last())
        compose.onNodeWithText(AccessWords.PREVIEW, ignoreCase = true).assertExists()
        assertTrue("previewed, not made", core.applied.isEmpty())
    }

    @Test fun anOthersLineOpensTheRuleItComesFrom() {
        var opened: String? = null
        show { DeviceAccessSection(Core(), "build-1", now = { 1796394900L }, onRule = { opened = it }) }
        compose.onNodeWithText("From: guests never open a shell on servers").performClick(); settle()
        assertEquals("86767daa40fa3b84d0041e7c93495b9fd766955afb48cbb207f0607a33d8c6de", opened)
    }

    @Test fun aDeviceNoRuleReachesSaysSo() {
        show { DeviceAccessSection(Core(), "mac", now = { 1796394900L }) }
        compose.onNodeWithText("No rule reaches mac now.").assertExists()
    }

    @Test fun computedSetsAreMarkedReadOnly() {
        show { GroupsScreen(Core(), "@all") }
        compose.onNodeWithText("read-only").assertExists()
        compose.onNodeWithText("servers").performClick(); settle()
        compose.onNodeWithText("read-only").assertDoesNotExist()
    }

    @Test fun aMemberOpensItsDevice() {
        var opened: String? = null
        show { GroupsScreen(Core(), "servers", onDevice = { opened = it }) }
        compose.onNodeWithText("dovm").performClick(); settle()
        assertEquals("dovm", opened)
    }

    @Test fun leavingTheLastGroupSaysTheDeviceJoinsDefault() {
        show { DeviceAccessSection(Core(), "build-1", now = { 1796394900L }) }
        compose.onNodeWithContentDescription("Remove from servers").performClick(); settle()
        compose.onNodeWithText("If removed from servers: build-1 joins @default.", substring = true).assertExists()
    }

    @Test fun aDeviceInNoGroupLeavesDefaultWhenAdded() {
        show { DeviceAccessSection(Core(), "pop-os", now = { 1796394900L }) }
        compose.onNodeWithText("+ group").performClick(); settle()
        compose.onNodeWithText("laptops").performClick(); settle()
        compose.onNodeWithText("If added to laptops: pop-os leaves @default.", substring = true).assertExists()
    }
}
