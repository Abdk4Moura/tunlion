package com.tunlion.android

import androidx.activity.ComponentActivity
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.unit.dp
import com.github.takahirom.roborazzi.captureScreenRoboImage
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.ParameterizedRobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowLooper
import java.io.File

/**
 * The access screens drawn on the JVM, no device: each state from the demo fixtures, at Pixel 6a
 * size, light and dark, to ACCESS_SHOTS_DIR/<state>-<theme>.png. Skipped unless ACCESS_SHOTS_DIR is
 * set. Run: android/scripts/access-shots.sh
 */
@RunWith(ParameterizedRobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w411dp-h914dp-420dpi")
class AccessShots(private val state: String, private val theme: String) {
    companion object {
        val STATES = listOf("rules", "rule-open", "composer", "composer-pick", "composer-clash", "refused", "device", "group", "group-default", "group-create")
        @JvmStatic
        @ParameterizedRobolectricTestRunner.Parameters(name = "{0}-{1}")
        fun params(): List<Array<Any>> = (System.getenv("ACCESS_SHOTS_ONLY")?.takeIf { it.isNotBlank() }?.split(',')?.map { it.trim() } ?: STATES)
            .flatMap { s -> listOf(arrayOf<Any>(s, "light"), arrayOf<Any>(s, "dark")) }
    }

    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    /** The demo core, with or without its last refusal. */
    private class ShotCore(private val refusal: Boolean, private val d: DemoCore = DemoCore()) : TunlionCore by d {
        override suspend fun accessLastRefusal(): String? = if (refusal) d.accessLastRefusal() else null
    }

    private fun settle() { repeat(8) { compose.mainClock.advanceTimeBy(250); ShadowLooper.idleMainLooper() }; compose.waitForIdle() }

    @Composable
    private fun Page(dark: Boolean, content: @Composable ColumnScope.() -> Unit) {
        // Dark through the configuration the theme reads (sheets inherit it), not a qualifier
        // change, which recreates the activity under an open sheet.
        val base = androidx.compose.ui.platform.LocalConfiguration.current
        val cfg = android.content.res.Configuration(base).apply {
            uiMode = (uiMode and android.content.res.Configuration.UI_MODE_NIGHT_MASK.inv()) or
                (if (dark) android.content.res.Configuration.UI_MODE_NIGHT_YES else android.content.res.Configuration.UI_MODE_NIGHT_NO)
        }
        androidx.compose.runtime.CompositionLocalProvider(androidx.compose.ui.platform.LocalConfiguration provides cfg) { TlTheme {
        Column(Modifier.fillMaxSize().background(LocalTl.current.bg).verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 24.dp), verticalArrangement = Arrangement.spacedBy(24.dp), content = content)
        } }
    }

    @Test fun shot() {
        val dir = System.getenv("ACCESS_SHOTS_DIR")
        assumeTrue("ACCESS_SHOTS_DIR not set", !dir.isNullOrBlank())
        java.util.TimeZone.setDefault(java.util.TimeZone.getTimeZone("UTC"))
        val core = ShotCore(refusal = state == "refused")
        compose.setContent {
            Page(theme == "dark") {
                when (state) {
                    "rules", "rule-open", "refused" -> RulesScreen(core, onGroups = {}, now = { 1796394900L })
                    "composer" -> {
                        val data = rememberAccess(core)
                        if (data.loaded) ComposerSheet(core, data, RuleDraft(who = AccessSelector("group", "laptops"), verb = "files",
                            on = AccessSelector("group", "servers")), 1796394900L, onDismiss = {}, onSaved = {})
                    }
                    "composer-pick", "composer-clash" -> {
                        val data = rememberAccess(core)
                        val start = if (state == "composer-pick") RuleDraft() else RuleDraft(who = AccessSelector("group", "laptops"),
                            verb = "shell", on = AccessSelector("group", "web-services"))
                        if (data.loaded) ComposerSheet(core, data, start, 1796394900L, onDismiss = {}, onSaved = {})
                    }
                    "device" -> DeviceAccessSection(core, "build-1", now = { 1796394900L })
                    "group" -> GroupsScreen(core, "servers")
                    "group-default" -> GroupsScreen(core, "@default")
                    "group-create" -> GroupsScreen(core, "servers")
                }
            }
        }
        settle()
        when (state) {
            "rule-open" -> compose.onNodeWithText("everyone may open a shell", substring = true).performClick()
            "device" -> { compose.onNodeWithText("+ group").performClick(); settle(); compose.onNodeWithText("laptops").performClick() }
            "composer-pick" -> {
                compose.onNodeWithContentDescription("Who: not chosen").performClick(); settle()
                compose.onNodeWithContentDescription("Find who").performTextInput("web-*")
            }
            "group-create" -> {
                compose.onNodeWithText("+ Create a group").performClick(); settle()
                compose.onNodeWithContentDescription("Group name").performTextInput("phones"); settle()
                compose.onAllNodesWithText("pixel").onLast().performClick()
            }
        }
        settle()
        File(dir!!).mkdirs()
        captureScreenRoboImage(File(dir, "$state-$theme.png").path)
    }
}
