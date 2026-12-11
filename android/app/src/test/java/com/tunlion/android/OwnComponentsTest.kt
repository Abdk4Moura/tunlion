package com.tunlion.android

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Every screen is drawn with the app's own components and tokens only
 * (Design.kt: PrimaryButton, SecondaryButton, TlSwitch, TlField, TlSheet,
 * TlDialog; IntentRow, QuietLink, CodeField). Material icons are allowed;
 * a stock material3 input, widget, button or dialog call anywhere in the
 * main sources fails here, so the generic look can't come back unnoticed.
 */
class OwnComponentsTest {
    // Stock components, called: the name followed by "(" or " {" and not part of a longer name.
    // Text and Icon are not components in this sense: typesetting and glyphs, allowed.
    private val stock = listOf("Button", "OutlinedButton", "TextButton", "IconButton", "FilledTonalButton", "ElevatedButton",
        "FilledIconButton", "OutlinedIconButton", "FloatingActionButton", "ExtendedFloatingActionButton",
        "TextField", "OutlinedTextField", "RadioButton", "SegmentedButton",
        "SingleChoiceSegmentedButtonRow", "MultiChoiceSegmentedButtonRow", "TopAppBar", "CenterAlignedTopAppBar",
        "MediumTopAppBar", "LargeTopAppBar", "FilterChip", "AssistChip", "InputChip", "SuggestionChip", "Card",
        "ElevatedCard", "OutlinedCard", "Checkbox", "Switch", "CircularProgressIndicator", "LinearProgressIndicator",
        "AlertDialog", "ModalBottomSheet", "Scaffold", "NavigationBar", "ListItem", "Surface")

    private fun mainDir(): File = listOf("src/main/java/com/tunlion/android", "app/src/main/java/com/tunlion/android")
        .map(::File).first { it.isDirectory }

    private fun codeOf(file: File): String = file.readText()
        .replace(Regex("/\\*[\\s\\S]*?\\*/"), "")
        .lines().joinToString("\n") { it.substringBefore("//") }

    private fun source(name: String): String = codeOf(File(mainDir(), name))

    @Test fun noScreenUsesStockMaterialComponents() {
        val hits = mainDir().listFiles { f -> f.extension == "kt" }.orEmpty().flatMap { file ->
            val code = codeOf(file)
            stock.mapNotNull { name ->
                Regex("(?<![A-Za-z0-9_.])$name\\s*[({]").find(code)?.let { "${file.name}: $name" }
            }
        }
        assertTrue("stock material3 components in the app sources: $hits", hits.isEmpty())
    }

    @Test fun debugDemoSourcesUseNoStockMaterialComponents() {
        val dir = listOf("src/debug/java/com/tunlion/android", "app/src/debug/java/com/tunlion/android")
            .map(::File).firstOrNull { it.isDirectory } ?: return
        val hits = dir.listFiles { f -> f.extension == "kt" }.orEmpty().flatMap { file ->
            val code = codeOf(file)
            stock.mapNotNull { name ->
                Regex("(?<![A-Za-z0-9_.])$name\\s*[({]").find(code)?.let { "${file.name}: $name" }
            }
        }
        assertTrue("stock material3 components in the debug demo sources: $hits", hits.isEmpty())
    }

    @Test fun noStringUsesAnEmDash() {
        val dirs = listOf("src/main/java/com/tunlion/android", "app/src/main/java/com/tunlion/android",
            "src/debug/java/com/tunlion/android", "app/src/debug/java/com/tunlion/android").map(::File).filter { it.isDirectory }
        val hits = dirs.flatMap { dir ->
            dir.listFiles { f -> f.extension == "kt" }.orEmpty().mapNotNull { file ->
                if (codeOf(file).contains('—')) file.name else null
            }
        }
        assertTrue("em dashes in the app sources (code only): $hits", hits.isEmpty())
    }

    @Test fun thePrimaryButtonIsTheAppsOwn() {
        val code = source("Design.kt")
        val body = code.substringAfter("internal fun PrimaryButton(").substringBefore("@Composable internal fun SecondaryButton(")
        assertTrue(body.isNotBlank())
        for (name in listOf("Button", "CircularProgressIndicator"))
            assertTrue("PrimaryButton calls $name", Regex("(?<![A-Za-z0-9_.])$name\\s*[({]").find(body) == null)
    }
}
