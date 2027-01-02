package com.tunlion.android

import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import uniffi.tunlion_core.LetInAction
import uniffi.tunlion_core.LetInForm
import uniffi.tunlion_core.LetInPath
import uniffi.tunlion_core.letInDefaultLength
import uniffi.tunlion_core.letInLengths
import uniffi.tunlion_core.letInPlan

internal object LetInStrings {
    const val TITLE = "Let someone in"
    const val SUB = "Pick who is joining. Each page says what will happen before anything is made."
    fun name(path: LetInPath) = when (path) {
        LetInPath.OWN_DEVICE -> "My own new device, someone at it"
        LetInPath.NOBODY -> "A device with nobody at it"
        LetInPath.PERSON -> "Another person"
        LetInPath.LATER -> "Someone asks for access later"
    }
    fun sub(path: LetInPath) = when (path) {
        LetInPath.OWN_DEVICE -> "A short code you type on the new device."
        LetInPath.NOBODY -> "A join key. Any device can join with it, as a temporary member."
        LetInPath.PERSON -> "What they may do on this phone, and for how long."
        LetInPath.LATER -> "Nothing to make now: their request comes to you."
    }
    const val MAKE_PAIRING = "Make pairing code"
    const val MAKE_GUEST = "Make guest code"
    const val REVIEW = "Review requests"
}

/** The four ways in, each its own page. */
@Composable
internal fun LetInScreen(onPath: (LetInPath) -> Unit) {
    val tl = LocalTl.current
    Text(LetInStrings.TITLE, style = TlType.display, color = tl.ink, modifier = Modifier.semantics { heading() })
    SecondaryText(LetInStrings.SUB)
    Column(Modifier.fillMaxWidth().panel()) {
        val icons = listOf(Icons.Outlined.Devices, Icons.Outlined.Dns, Icons.Outlined.PersonAdd, Icons.Outlined.Schedule)
        LetInPath.entries.forEachIndexed { i, path ->
            if (i > 0) Hairline()
            IntentRow(icons[i], LetInStrings.name(path), LetInStrings.sub(path)) { onPath(path) }
        }
    }
}

/** One path: its choices, then the sentence and the button the core made together (`let_in_plan`). */
@Composable
internal fun LetInPathScreen(core: TunlionCore, path: LetInPath, onCode: (CoreInviteKind, Long?) -> Unit, onRequests: () -> Unit) {
    val tl = LocalTl.current
    var group by rememberSaveable { mutableStateOf("") }
    var temporary by rememberSaveable { mutableStateOf(false) }
    var many by rememberSaveable { mutableStateOf(false) }
    var length by rememberSaveable { mutableIntStateOf(letInDefaultLength(path).toInt()) }
    var waiting by remember { mutableIntStateOf(0) }
    LaunchedEffect(path) { if (path == LetInPath.LATER) waiting = core.phoneRequests().count { it.askerKind != "your device" } }
    val lengths = remember(path) { letInLengths(path).mapIndexed { i, label -> i to label } }
    Text(LetInStrings.name(path), style = TlType.title, color = tl.ink, modifier = Modifier.semantics { heading() })
    when (path) {
        LetInPath.NOBODY -> {
            TlField(group, { group = it.take(64) }, "Group the devices join", mono = true, placeholder = "ci")
            Choices("How many devices", listOf(false to "One device", true to "Any number"), many) { many = it }
            Choices("Each device stays", listOf(false to "Until removed", true to "Removed when it ends"), temporary) { temporary = it }
            Choices("Devices can join for", lengths, length) { length = it }
        }
        LetInPath.PERSON -> {
            SectionLabel("They may")
            Text("Send files to this phone", style = TlType.body, color = tl.ink)
            Choices("The code works for", lengths, length) { length = it }
        }
        else -> Unit
    }
    val plan = letInPlan(LetInForm(path, core.canInvite, group, temporary, many, length.toUInt(), waiting.toUInt()))
    Text(plan.line, style = TlType.body, color = tl.ink, modifier = Modifier.testTag("let-in-preview"))
    when (val action = plan.action) {
        is LetInAction.OwnCode -> PrimaryButton(LetInStrings.MAKE_PAIRING) { onCode(CoreInviteKind.OWN_DEVICE, null) }
        is LetInAction.PersonCode -> PrimaryButton(LetInStrings.MAKE_GUEST) { onCode(CoreInviteKind.PERSON, action.seconds.toLong()) }
        is LetInAction.Command -> CommandLine(action.command)
        LetInAction.Requests -> PrimaryButton(LetInStrings.REVIEW) { onRequests() }
        null -> Unit
    }
}
