package com.tunlion.android

import android.view.View
import android.view.Window
import androidx.activity.ComponentActivity
import androidx.compose.material3.Text
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.window.DialogWindowProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * The app's sheet (TlSheet: the exit node picker, the actions, the
 * composer) reaches the foot of the screen: its window draws behind the
 * system bars, the scrim covers them, and the panel pads its own content
 * by the navigation bar. A window that fits the system bars stops the
 * panel above the navigation bar, with the page showing under it.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w411dp-h914dp-420dpi")
class SheetInsetsTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    @Test fun theSheetWindowDrawsBehindTheSystemBars() {
        var view: View? = null
        compose.setContent {
            TlTheme { TlSheet(onDismiss = {}) { view = LocalView.current; Text("Exit node") } }
        }
        compose.waitForIdle()
        compose.onNodeWithText("Exit node").assertExists()
        val window: Window? = generateSequence(view) { it.parent as? View }
            .filterIsInstance<DialogWindowProvider>().firstOrNull()?.window
        assertNotNull("the sheet lives in its own dialog window", window)
        val fits = Window::class.java.classLoader!!.loadClass("com.android.internal.policy.PhoneWindow")
            .getDeclaredField("mDecorFitsSystemWindows").apply { isAccessible = true }.getBoolean(window)
        assertFalse("the sheet's window must not fit the system bars (it would stop above the navigation bar)", fits)
        val lp = window!!.attributes
        assertEquals("full width", android.view.ViewGroup.LayoutParams.MATCH_PARENT, lp.width)
    }
}
