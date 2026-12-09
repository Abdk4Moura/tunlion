package com.tunlion.android

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * Checking the recovery words (spec R-A): three random positions, typed, not
 * all twelve and not a tick. Proves the words were written down; the phrase's
 * own checksum still guards a restore. One strings table, shared word for word
 * with the CLI's first run.
 */
internal object RecoveryStrings {
    const val WRITTEN = "I've written them down"
    const val CHECK_TITLE = "Check three words"
    fun checkSub(p: List<Int>) = "Type words ${p[0]}, ${p[1]} and ${p[2]} from your paper."
    fun field(n: Int) = "Word $n"
    fun mismatch(n: Int) = "That doesn't match word $n. Check your paper and try again."
    const val FINISH = "Finish setup"
    const val SHOW_AGAIN = "Show the words again"
}

/** Three distinct positions (1-based), sorted, from a phrase of [count] words. */
internal fun pickCheckPositions(count: Int, random: kotlin.random.Random = kotlin.random.Random.Default): List<Int> {
    require(count >= 3)
    return (1..count).shuffled(random).take(3).sorted()
}

/** The positions whose typed word differs from the phrase (trimmed, case-insensitive). */
internal fun mismatchedPositions(phrase: String, answers: Map<Int, String>): List<Int> {
    val words = phrase.trim().split(Regex("\\s+"))
    return answers.filter { (n, typed) -> words.getOrNull(n - 1)?.equals(typed.trim(), ignoreCase = true) != true }
        .keys.sorted()
}

@Composable
internal fun RecoveryCheck(phrase: String, busy: Boolean, onShowAgain: () -> Unit, onConfirm: () -> Unit) {
    val tl = LocalTl.current
    val count = remember(phrase) { phrase.trim().split(Regex("\\s+")).size }
    val positions = rememberSaveable(phrase) { pickCheckPositions(count) }
    val answers = remember(phrase) { mutableStateMapOf<Int, String>() }
    var wrong by remember { mutableStateOf<List<Int>>(emptyList()) }
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text(RecoveryStrings.CHECK_TITLE, style = TlType.display, color = tl.ink, modifier = Modifier.semantics { heading() })
        Text(RecoveryStrings.checkSub(positions), style = TlType.body, color = tl.sub)
    }
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        positions.forEachIndexed { i, n ->
            OutlinedTextField(answers[n].orEmpty(), { answers[n] = it; wrong = emptyList() },
                modifier = Modifier.fillMaxWidth(), singleLine = true, enabled = !busy,
                label = { Text(RecoveryStrings.field(n)) }, isError = n in wrong,
                supportingText = if (n in wrong) ({ Text(RecoveryStrings.mismatch(n)) }) else null,
                textStyle = TlType.mono.copy(fontSize = 17.sp),
                shape = Radii.control,
                // No suggestions, no autocorrect, no capitals: the keyboard must not learn these words.
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false,
                    keyboardType = KeyboardType.Password, imeAction = if (i < 2) ImeAction.Next else ImeAction.Done))
        }
    }
    PrimaryButton(RecoveryStrings.FINISH, busy, enabled = positions.all { !answers[it].isNullOrBlank() }) {
        val miss = mismatchedPositions(phrase, positions.associateWith { answers[it].orEmpty() })
        if (miss.isEmpty()) onConfirm() else wrong = miss
    }
    TextButton(onClick = onShowAgain, enabled = !busy) { Text(RecoveryStrings.SHOW_AGAIN, color = tl.ink) }
}

