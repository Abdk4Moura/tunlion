package com.tunlion.android

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The join and Connect screens are drawn with the app's own components and tokens only
 * (Design.kt, IntentRow, PrimaryButton, QuietLink, CodeField). A stock material3 component
 * call in their source fails here, so the generic look can't come back unnoticed.
 */
class OwnComponentsTest {
    private val screens = listOf("Connect.kt", "JoinScreen.kt", "Onboarding.kt", "PhoneRole.kt")
    // Stock components, called: the name followed by "(" or " {" and not part of a longer name.
    private val stock = listOf("Button", "OutlinedButton", "TextButton", "IconButton", "FilledTonalButton", "ElevatedButton",
        "FilledIconButton", "OutlinedIconButton", "TextField", "OutlinedTextField", "RadioButton", "SegmentedButton",
        "SingleChoiceSegmentedButtonRow", "MultiChoiceSegmentedButtonRow", "TopAppBar", "CenterAlignedTopAppBar",
        "MediumTopAppBar", "LargeTopAppBar", "FilterChip", "AssistChip", "InputChip", "SuggestionChip", "Card",
        "ElevatedCard", "OutlinedCard", "Checkbox", "Switch", "CircularProgressIndicator", "LinearProgressIndicator",
        "AlertDialog", "Scaffold", "NavigationBar", "ListItem")

    private fun source(name: String): String {
        val dir = listOf("src/main/java/com/tunlion/android", "app/src/main/java/com/tunlion/android")
            .map(::File).first { it.isDirectory }
        // Comments may name a component; only code is checked.
        return File(dir, name).readText()
            .replace(Regex("/\\*[\\s\\S]*?\\*/"), "")
            .lines().joinToString("\n") { it.substringBefore("//") }
    }

    @Test fun joinAndConnectScreensUseNoStockMaterialComponents() {
        val hits = screens.flatMap { file ->
            val code = source(file)
            stock.mapNotNull { name ->
                Regex("(?<![A-Za-z0-9_.])$name\\s*[({]").find(code)?.let { "$file: $name" }
            }
        }
        assertTrue("stock material3 components on the join or Connect screens: $hits", hits.isEmpty())
    }

    @Test fun thePrimaryButtonIsTheAppsOwn() {
        val code = source("TunlionApp.kt")
        val body = code.substringAfter("internal fun PrimaryButton(").substringBefore("@Composable internal fun TlSpinner")
        assertTrue(body.isNotBlank())
        for (name in listOf("Button", "CircularProgressIndicator"))
            assertTrue("PrimaryButton calls $name", Regex("(?<![A-Za-z0-9_.])$name\\s*[({]").find(body) == null)
    }
}
