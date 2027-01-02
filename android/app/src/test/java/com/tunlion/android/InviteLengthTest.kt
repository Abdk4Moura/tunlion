package com.tunlion.android

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** The code is made for the length that was picked, whatever that length is. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], qualifiers = "w411dp-h914dp-420dpi")
class InviteLengthTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    private class Recording(private val d: DemoCore = DemoCore()) : TunlionCore by d {
        val asked = mutableListOf<Long>()
        override suspend fun invite(kind: CoreInviteKind, lengthSecs: Long): CoreInviteResult {
            asked += lengthSecs
            return CoreInviteResult.Failed(CoreResult.Failure(CoreErrorKind.ENGINE_NOT_LINKED, "stop here"))
        }
    }

    @Test fun aPersonsCodeIsMadeForTheLengthPicked() {
        val core = Recording()
        compose.setContent { TlTheme { Column { InviteScreen(core, CoreInviteKind.PERSON, 86_400L) {} } } }
        compose.waitForIdle()
        assertEquals(listOf(86_400L), core.asked)
    }
}
