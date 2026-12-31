package com.tunlion.android

import androidx.compose.ui.platform.testTag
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
            TlField(answers[n].orEmpty(), { answers[n] = it; wrong = emptyList() }, RecoveryStrings.field(n), enabled = !busy,
                error = if (n in wrong) RecoveryStrings.mismatch(n) else null, mono = true,
                // No suggestions, no autocorrect, no capitals: the keyboard must not learn these words.
                keyboard = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false,
                    keyboardType = KeyboardType.Password, imeAction = if (i < 2) ImeAction.Next else ImeAction.Done))
        }
    }
    PrimaryButton(RecoveryStrings.FINISH, busy, enabled = positions.all { !answers[it].isNullOrBlank() }) {
        val miss = mismatchedPositions(phrase, positions.associateWith { answers[it].orEmpty() })
        if (miss.isEmpty()) onConfirm() else wrong = miss
    }
    QuietLink(RecoveryStrings.SHOW_AGAIN, Modifier.fillMaxWidth()) { if (!busy) onShowAgain() }
}


/** The opt-in after the check (spec R-D): the default is no copy. */
@Composable
internal fun SealOffer(phrase: String, busy: Boolean, onDone: () -> Unit) {
    val tl = LocalTl.current
    val activity = androidx.compose.ui.platform.LocalContext.current as? androidx.fragment.app.FragmentActivity
    var line by remember { mutableStateOf<String?>(null) }
    var sealing by remember { mutableStateOf(false) }
    Text(SealStrings.OFFER_TITLE, style = TlType.display, color = tl.ink, modifier = Modifier.semantics { heading() })
    Text(SealStrings.OFFER_BODY, style = TlType.body, color = tl.sub)
    line?.let { Text(it, style = TlType.small, color = tl.ink, modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }) }
    PrimaryButton(SealStrings.NOT_NOW, busy || sealing, onClick = onDone)
    SecondaryButton(SealStrings.KEEP, enabled = !busy && !sealing && activity != null) {
        val a = activity ?: return@SecondaryButton
        sealing = true
        SealedPhrase.seal(a, phrase) { ok -> sealing = false; if (ok) onDone() else line = SealStrings.CANCELLED }
    }
}

/** Settings > Recovery words: the sealed copy, shown or removed with a fingerprint. */
@Composable
internal fun RecoveryWordsGroup(onSensitiveScreen: (Boolean) -> Unit = {}) {
    val tl = LocalTl.current
    val context = androidx.compose.ui.platform.LocalContext.current
    val activity = context as? androidx.fragment.app.FragmentActivity
    var has by remember { mutableStateOf(SealedPhrase.has(context)) }
    var shown by remember { mutableStateOf<String?>(null) }
    var line by remember { mutableStateOf<String?>(null) }
    var confirmRemove by remember { mutableStateOf(false) }
    SettingGroup("Recovery words") {
        SettingRow(SealStrings.ROW, if (has) "On" else "Off", detail = if (has) null else SealStrings.ROW_OFF_DETAIL)
        if (has) {
            Hairline()
            SettingRow(SealStrings.SHOW, onClick = { activity?.let { a -> SealedPhrase.open(a) { words -> if (words != null) shown = words else line = SealStrings.CANCELLED } } })
            Hairline()
            SettingRow(SealStrings.REMOVE, onClick = { confirmRemove = true })
        }
    }
    line?.let { Text(it, style = TlType.small, color = tl.sub, modifier = Modifier.padding(horizontal = 4.dp)) }
    if (confirmRemove) TlConfirmDialog("remove-words", SealStrings.REMOVE_TITLE, SealStrings.REMOVE_BODY,
        confirmLabel = SealStrings.REMOVE_CONFIRM, destructive = true,
        onConfirm = { confirmRemove = false; SealedPhrase.remove(context); has = false; line = SealStrings.REMOVED },
        onDismiss = { confirmRemove = false })
    shown?.let { words ->
        // The words on screen: kept out of screenshots, recents and the review capture while shown.
        // The dialog is its own window, so it is made secure itself, not only the activity's.
        DisposableEffect(Unit) {
            activity?.window?.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
            onSensitiveScreen(true)
            onDispose {
                activity?.window?.clearFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
                onSensitiveScreen(false)
            }
        }
        androidx.compose.ui.window.Dialog(onDismissRequest = { shown = null },
            properties = androidx.compose.ui.window.DialogProperties(securePolicy = androidx.compose.ui.window.SecureFlagPolicy.SecureOn)) {
            Column(Modifier.testTag(screenTag("recovery-words")).fillMaxWidth().panel().padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text("Your recovery words", style = TlType.heading, color = tl.ink,
                    modifier = Modifier.semantics { heading() })
                WordGrid(words)
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                    Box(Modifier.weight(1f)) { PrintSheetAction(words) }
                    PrimaryButton("Done", modifier = Modifier.weight(1f)) { shown = null }
                }
            }
        }
    }
}
