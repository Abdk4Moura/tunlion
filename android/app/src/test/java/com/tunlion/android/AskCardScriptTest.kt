package com.tunlion.android

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.text.TextLayoutResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** An ask to run a script shows the whole script: every line, unclipped, in monospace. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w411dp-h914dp-420dpi")
class AskCardScriptTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    private fun layout(text: String): TextLayoutResult {
        val results = mutableListOf<TextLayoutResult>()
        compose.onNodeWithText(text).fetchSemanticsNode().config[SemanticsActions.GetTextLayoutResult].action!!(results)
        return results.single()
    }

    @Test fun aLongScriptRendersEveryLine() {
        val script = (1..300).map { "| echo step $it" } + ("| " + "x".repeat(400) + " && rm -r ./build")
        val detail = listOf("Once, before 14:35", "SHA-256 " + "ab".repeat(32)) + script
        val card = CoreOwnerAskCard("a", "Let ci run a script as root on build-1", "s", detail, null, "c", "q",
            listOf(10, 20, 30), CoreOwnerAskState.OPEN, null, 0, "k")
        org.robolectric.Shadows.shadowOf(org.robolectric.RuntimeEnvironment.getApplication())
            .grantPermissions("android.permission.HIDE_OVERLAY_WINDOWS")
        compose.setContent { TlTheme { Column(Modifier.verticalScroll(rememberScrollState())) { AskCard(DemoCore(), card) {} } } }
        compose.waitForIdle()
        for (line in detail) {
            val drawn = layout(line)
            assertEquals(line, Int.MAX_VALUE, drawn.layoutInput.maxLines)
            assertFalse(line, drawn.didOverflowHeight)
            assertFalse(line, (0 until drawn.lineCount).any { drawn.isLineEllipsized(it) })
            assertEquals(line, line.length, drawn.getLineEnd(drawn.lineCount - 1))
        }
        for (line in script) assertEquals(line, TlMono, layout(line).layoutInput.style.fontFamily)
    }
}
