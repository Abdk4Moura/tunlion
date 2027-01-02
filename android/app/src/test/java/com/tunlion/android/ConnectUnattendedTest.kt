package com.tunlion.android

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import uniffi.tunlion_core.LetInPath

/** Connect has one way for a device nobody is at: Let someone in's page, whether or not this phone makes codes. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], qualifiers = "w411dp-h914dp-420dpi")
class ConnectUnattendedTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    @Test fun theUnattendedRowOpensLetSomeoneInAndConnectShowsNoKeyCommandOfItsOwn() {
        var opened = 0
        compose.setContent { TlTheme { Column {
            ConnectTail(IncomingOffer.ELSEWHERE, false, false, {}, {}, { opened++ }, {}, {})
        } } }
        compose.onNodeWithText(ConnectStrings.MORE).performClick()
        compose.waitForIdle()
        compose.onNodeWithText(LetInStrings.name(LetInPath.NOBODY)).performClick()
        assertEquals(1, opened)
        compose.onNodeWithText("join-key", substring = true).assertDoesNotExist()
    }
}
