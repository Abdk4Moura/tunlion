package com.tunlion.android

import android.content.ClipboardManager
import android.content.Context
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.*
import androidx.compose.animation.core.*
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * "I have a code or an invitation": one field that takes a pairing code, a
 * join key or an invitation, typed or pasted, and says what it looks like as
 * it is typed (the CLI's `tunlion join` reader, JoinEntry). An invitation file
 * is the one other way in. What the input is decides the next step: a code or
 * a key joins with its button; an invitation shows who sent it first.
 */
@Composable
internal fun JoinScreen(core: TunlionCore, busy: Boolean, invitationsSupported: Boolean, unsupportedReason: String?,
    codeSupported: Boolean, deviceName: String?, openedInvitation: ByteArray?,
    onJoinCode: (String, String, JoinAs?) -> Unit, onJoinKey: (ByteArray, String, JoinAs?) -> Unit,
    onJoinInvitation: (ByteArray, String) -> Unit, onReceiveFile: (String) -> Unit,
    /** A code or key join as one of the owner's devices is waiting on the owner's approval. */
    waitingForApproval: Boolean = false, approval: CoreJoinApproval? = null, onWaitingDone: () -> Unit = {},
    /** Whether this phone is reachable now: the owner's approval reaches it only then. */
    available: Boolean = true, onMakeAvailable: () -> Unit = {},
    /** Capture tests start the field with text and a choice; the app never does. */
    initialText: String = "", initialJoinAs: JoinAs? = null,
    /**
     * Connect: the same field under Connect's title, and, while the field is empty, Connect's
     * other way (show a code for another device) in place of the file row. Takes the file picker.
     */
    connectTail: (@Composable (pickFile: () -> Unit) -> Unit)? = null) {
    val tl = LocalTl.current
    if (waitingForApproval) { WaitingForApproval(approval, available, busy, onMakeAvailable, onWaitingDone); return }
    val context = LocalContext.current
    val view = LocalView.current
    val scope = rememberCoroutineScope()
    // Secret material (an invitation, a join key) is never saved to the instance state bundle.
    var typed by rememberSaveable { mutableStateOf(initialText.takeUnless { JoinEntry.isSecret(it) } ?: "") }
    var secret by remember { mutableStateOf(initialText.takeIf { JoinEntry.isSecret(it) }) }
    val text = secret ?: typed
    // An invitation file: read once per pick; this same array goes to the preview and to the join.
    var fileBytes by remember { mutableStateOf(openedInvitation) }
    var refusal by remember { mutableStateOf<String?>(null) }
    var shake by remember { mutableIntStateOf(0) }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) scope.launch {
            refusal = null
            try {
                val bytes = withContext(Dispatchers.IO) { readInvitationFile(context, uri) }
                typed = ""; secret = null; fileBytes = bytes
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (_: Exception) { refusal = JoinStrings.READ_FAILED; shake++ }
        }
    }
    fun setText(next: String) {
        refusal = null
        fileBytes = null
        if (JoinEntry.isSecret(next)) { secret = next.trim(); typed = "" } else { secret = null; typed = next }
    }
    fun clear() { setText(""); fileBytes = null }

    val input = remember(text) { JoinEntry.classify(text) }
    val pastedBytes = remember(secret) { secret?.takeIf { JoinEntry.isInvitation(it) }?.toByteArray() }
    val invitation = fileBytes ?: pastedBytes
    val clipboard = rememberClipboardText(context)

    // One firm tick when the input becomes something whole (a code, a key, an invitation).
    val whole = input is JoinEntry.Input.PairingCode || input is JoinEntry.Input.JoinKey ||
        input is JoinEntry.Input.Invitation || fileBytes != null
    LaunchedEffect(whole) { if (whole) tick(view, strong = true) }

    Column(verticalArrangement = Arrangement.spacedBy(Sp.s8)) {
        if (connectTail != null) {
            Text(ConnectStrings.TITLE, style = TlType.display, color = tl.ink, modifier = Modifier.semantics { heading() })
        } else {
            Text(JoinStrings.TITLE, style = TlType.display, color = tl.ink, modifier = Modifier.semantics { heading() })
            Text(JoinStrings.SUB, style = TlType.body, color = tl.sub)
        }
    }

    val hint: Hint = when {
        refusal != null -> Hint(refusal!!, HintTone.BAD)
        fileBytes != null -> if (invitationsSupported) Hint(JoinStrings.INVITATION_READY, HintTone.OK)
            else Hint(JoinStrings.INVITATION_OFF, HintTone.BAD)
        else -> when (input) {
            JoinEntry.Input.Empty -> Hint(JoinStrings.EMPTY_HINT, HintTone.QUIET)
            is JoinEntry.Input.Partial -> Hint(input.hint,
                if (input.hint == JoinStrings.TOO_LONG || input.hint == JoinStrings.KEY_CUT) HintTone.BAD else HintTone.QUIET)
            is JoinEntry.Input.PairingCode -> if (codeSupported) Hint(JoinStrings.READY, HintTone.OK)
                else Hint(JoinTextStrings.CODE_NOT_YET, HintTone.WARN)
            is JoinEntry.Input.FileCode -> Hint(JoinStrings.FILE_CODE, HintTone.QUIET)
            is JoinEntry.Input.JoinKey -> if (core.canJoinWithKey) Hint(JoinStrings.KEY_READY, HintTone.OK)
                else Hint(JoinStrings.KEY_OFF, HintTone.WARN)
            is JoinEntry.Input.Invitation -> if (invitationsSupported) Hint(JoinStrings.INVITATION_READY, HintTone.OK)
                else Hint(JoinStrings.INVITATION_OFF, HintTone.BAD)
        }
    }
    // How a code or a key joins: the person chooses, each time, before Join is offered. Nothing is preselected.
    var joinAs by rememberSaveable(input.javaClass) { mutableStateOf(initialJoinAs) }
    var name by rememberSaveable { mutableStateOf(deviceName.orEmpty()) }
    val submitCode = (input as? JoinEntry.Input.PairingCode)?.code?.takeIf { codeSupported && fileBytes == null }
    // The choice is offered only where the core takes it; elsewhere the credential decides.
    val choosing = core.joinAsChoice
    fun joinCode() { val code = submitCode; if (code != null && (!choosing || joinAs != null)) onJoinCode(code, name, joinAs) }
    fun joinKey(token: String) {
        if (choosing && joinAs == null) return
        // As bytes, which the core wipes once it has its copy; the field lets go of the key at once.
        val key = token.toByteArray(Charsets.UTF_8)
        setText("")
        onJoinKey(key, name, joinAs)
    }

    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        CodeField(text, onValue = ::setText,
            held = when {
                fileBytes != null -> JoinStrings.invitationFile(fileBytes!!.size)
                secret != null -> JoinEntry.heldLabel(secret!!)
                else -> null
            },
            heldIsKey = secret?.startsWith(JoinEntry.KEY_PREFIX) == true && fileBytes == null,
            tone = hint.tone, enabled = !busy, shakeKey = shake,
            canPaste = clipboard && text.isEmpty() && fileBytes == null,
            onPaste = {
                when (val p = JoinEntry.paste(readClipboard(context))) {
                    is JoinEntry.Paste.Fill -> setText(p.value)
                    is JoinEntry.Paste.Refuse -> { refusal = p.reason; shake++ }
                }
            },
            onClear = ::clear,
            onGo = ::joinCode,
            autoFocus = openedInvitation == null && initialText.isEmpty())
        HintLine(hint)
        if (input is JoinEntry.Input.FileCode && fileBytes == null) {
            QuietButton(JoinStrings.RECEIVE_FILE, enabled = !busy) { onReceiveFile(input.code) }
        }
    }

    when {
        invitation != null && invitationsSupported -> InvitationReview(core, invitation, deviceName, busy, onJoin = onJoinInvitation)
        invitation != null -> unsupportedReason?.let { Details(it) }
        input is JoinEntry.Input.JoinKey && core.canJoinWithKey -> {
            if (choosing) JoinAsChoice(joinAs, enabled = !busy) { joinAs = it }
            NameField(name, { name = it }, enabled = !busy)
            PrimaryButton(JoinStrings.JOIN_KEY, busy, enabled = !choosing || joinAs != null) { joinKey(input.token) }
        }
        input is JoinEntry.Input.PairingCode && codeSupported -> {
            if (choosing) JoinAsChoice(joinAs, enabled = !busy) { joinAs = it }
            NameField(name, { name = it }, enabled = !busy)
            PrimaryButton(JoinStrings.JOIN_CODE, busy, enabled = submitCode != null && (!choosing || joinAs != null), onClick = ::joinCode)
        }
        // What the field holds can't join here (its hint says why): nothing more to offer, no dead button.
        input is JoinEntry.Input.JoinKey || input is JoinEntry.Input.PairingCode -> Unit
        connectTail != null -> connectTail { picker.launch(arrayOf("*/*")) }
        else -> {
            // Only a way that works in this build is shown.
            if (invitationsSupported) {
                OrRule()
                Column(Modifier.fillMaxWidth().panel()) {
                    IntentRow(Icons.Outlined.FileOpen, JoinStrings.FILE, JoinStrings.FILE_SUB, enabled = !busy) { picker.launch(arrayOf("*/*")) }
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.padding(horizontal = 4.dp)) {
                Icon(Icons.Outlined.QrCode2, null, Modifier.size(18.dp).padding(top = 1.dp), tint = tl.sub)
                Text(JoinStrings.QR, style = TlType.small, color = tl.sub)
            }
        }
    }
}

internal enum class HintTone { QUIET, OK, WARN, BAD }
internal data class Hint(val text: String, val tone: HintTone)

/**
 * The field. A code is drawn as it is spoken: each word a chip, the number a
 * row of four digit slots, with the shape ghosted before anything is typed.
 * An invitation or a join key is held whole and drawn only as what it is and
 * its length. The real text field underneath takes the keyboard, the IME's
 * paste and TalkBack; the chips are what the eye reads.
 */
@Composable
internal fun CodeField(text: String, onValue: (String) -> Unit, held: String?, heldIsKey: Boolean, tone: HintTone,
    enabled: Boolean, shakeKey: Int, canPaste: Boolean, onPaste: () -> Unit, onClear: () -> Unit, onGo: () -> Unit,
    autoFocus: Boolean = false) {
    val tl = LocalTl.current
    // Opened to type a code: the field takes focus, so the keyboard is up and the thumb is already there.
    val focus = remember { androidx.compose.ui.focus.FocusRequester() }
    LaunchedEffect(Unit) { if (autoFocus) try { focus.requestFocus() } catch (_: IllegalStateException) { } }
    val reduced = LocalReducedMotion.current
    val interaction = remember { MutableInteractionSource() }
    val focused by interaction.collectIsFocusedAsState()
    val border by animateColorAsState(when {
        tone == HintTone.BAD -> tl.bad
        tone == HintTone.OK -> tl.ok
        focused -> tl.ink
        else -> tl.rule
    }, tween(160), label = "field-border")
    val width by animateDpAsState(if (focused || tone == HintTone.OK || tone == HintTone.BAD) 1.5.dp else 1.dp, tween(160), label = "field-width")
    // A refusal shakes the field once, a short damped sway (none with animations off).
    val sway = remember { Animatable(0f) }
    LaunchedEffect(shakeKey) {
        if (shakeKey == 0 || reduced) return@LaunchedEffect
        sway.snapTo(0f)
        sway.animateTo(0f, keyframes { durationMillis = 360; 10f at 50; -8f at 120; 5f at 190; -2f at 260 })
    }
    val shown = if (held != null) "" else text
    val value = TextFieldValue(shown, TextRange(shown.length))
    BasicTextField(value, onValueChange = { next ->
            // Secret material keeps its exact text; everything else is cleaned the way the CLI cleans a code.
            val raw = if (held != null && !JoinEntry.isSecret(next.text)) text + next.text else next.text
            onValue(if (JoinEntry.isSecret(raw)) raw.take(16_384) else JoinEntry.format(raw).take(JoinEntry.MAX_CODE + 8))
        },
        enabled = enabled, singleLine = true, interactionSource = interaction,
        textStyle = TlType.mono.copy(color = tl.ink.copy(alpha = 0f)), cursorBrush = SolidColor(tl.ink.copy(alpha = 0f)),
        keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false,
            keyboardType = KeyboardType.Password, imeAction = ImeAction.Go),
        keyboardActions = KeyboardActions(onGo = { onGo() }),
        modifier = Modifier.fillMaxWidth().testTag("join-field").focusRequester(focus)
            .graphicsLayer { translationX = sway.value * density }
            .semantics {
                contentDescription = JoinStrings.FIELD_SPOKEN
                stateDescription = held ?: text.ifEmpty { JoinStrings.EMPTY_HINT }
            },
        decorationBox = { inner ->
            Row(Modifier.fillMaxWidth().heightIn(min = 76.dp).clip(Radii.card).background(tl.surf, Radii.card)
                .border(BorderStroke(width, border), Radii.card).padding(start = 12.dp, end = 2.dp, top = 12.dp, bottom = 12.dp),
                verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.weight(1f), contentAlignment = Alignment.CenterStart) {
                    // The real field, invisible, under the drawing: it owns input and the caret position.
                    Box(Modifier.matchParentSize().alpha(0f)) { inner() }
                    if (held != null) HeldChip(held, heldIsKey) else CodePieces(text, focused)
                }
                Box(Modifier.size(48.dp), contentAlignment = Alignment.Center) {
                    when {
                        held != null || text.isNotEmpty() -> Box(Modifier.size(44.dp).clip(Radii.control)
                            .clickable(enabled = enabled, role = androidx.compose.ui.semantics.Role.Button, onClick = onClear)
                            .semantics { contentDescription = JoinStrings.CLEAR }, contentAlignment = Alignment.Center) {
                            Icon(Icons.Outlined.Close, null, tint = tl.sub)
                        }
                    }
                }
            }
        })
    AnimatedVisibility(canPaste, enter = fadeIn(tween(160)) + expandVertically(spring(stiffness = Spring.StiffnessMediumLow)),
        exit = fadeOut(tween(100)) + shrinkVertically(tween(160))) {
        PasteBar(enabled, onPaste)
    }
}

/** Offered only while the clipboard holds text and the field is empty: one tap fills it. */
@Composable
private fun PasteBar(enabled: Boolean, onPaste: () -> Unit) {
    val tl = LocalTl.current
    val press = remember { MutableInteractionSource() }
    val pressed by press.collectIsPressedAsState()
    Row(Modifier.fillMaxWidth().pressScale(pressed).clip(Radii.control).background(tl.soft, Radii.control)
        .clickable(press, indication(), enabled = enabled, role = androidx.compose.ui.semantics.Role.Button, onClick = onPaste)
        .semantics { contentDescription = JoinStrings.PASTE_SPOKEN }
        .heightIn(min = 48.dp).padding(horizontal = 14.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Icon(Icons.Outlined.ContentPaste, null, Modifier.size(18.dp), tint = tl.ink)
        Text(JoinStrings.PASTE, style = TlType.body.copy(fontWeight = FontWeight.SemiBold), color = tl.ink)
        Text(JoinStrings.PASTE_SUB, style = TlType.small, color = tl.sub, modifier = Modifier.weight(1f))
    }
}

@Composable
private fun indication() = androidx.compose.foundation.LocalIndication.current

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun CodePieces(text: String, focused: Boolean) {
    val tl = LocalTl.current
    // Empty: plain words, never a drawn example (a ghosted code reads as already filled in).
    if (text.isEmpty()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (focused) Caret(true, Modifier.padding(end = 4.dp))
            Text(ConnectStrings.FIELD_LABEL, style = TlType.body.copy(fontSize = 17.sp), color = tl.sub)
        }
        return
    }
    val ghost = false
    val pieces = JoinEntry.pieces(text)
    // After two words and a dash, the number is next: four empty slots say so.
    val words = pieces.count { !it.number && it.text.isNotEmpty() }
    val expectNumber = !ghost && text.endsWith("-") && words >= 2
    val shownPieces = if (expectNumber) pieces.dropLast(1) + JoinEntry.Piece("", true) else pieces
    // Each group after the first carries its dash, so a wrapped line starts with "- 3141", never a lone dash.
    FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp), verticalArrangement = Arrangement.spacedBy(8.dp),
        itemVerticalAlignment = Alignment.CenterVertically) {
        if (ghost && focused) Caret(true, Modifier.padding(end = 2.dp))
        shownPieces.forEachIndexed { index, piece ->
            val last = index == shownPieces.lastIndex
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                if (index > 0) Text("-", style = TlType.mono.copy(fontSize = 17.sp), color = if (ghost) tl.rule else tl.sub)
                when {
                    piece.number && (piece.text.length <= JoinEntry.PAIR_DIGITS) -> DigitSlots(piece.text, ghost, focused && last)
                    piece.text.isEmpty() -> Caret(focused)
                    else -> WordChip(piece.text, ghost, caret = focused && last && !ghost)
                }
            }
        }
    }
}

@Composable
private fun WordChip(word: String, ghost: Boolean, caret: Boolean) {
    val tl = LocalTl.current
    val appear = remember { Animatable(if (ghost) 1f else 0.9f) }
    val reduced = LocalReducedMotion.current
    LaunchedEffect(Unit) { if (!reduced) appear.animateTo(1f, spring(dampingRatio = 0.6f, stiffness = Spring.StiffnessMedium)) else appear.snapTo(1f) }
    Row(Modifier.graphicsLayer { scaleX = appear.value; scaleY = appear.value }
        .then(if (ghost) Modifier.border(1.dp, tl.rule, Radii.control) else Modifier.background(tl.soft, Radii.control))
        .heightIn(min = 40.dp).padding(horizontal = 8.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Text(word, style = TlType.mono.copy(fontSize = 17.sp, fontWeight = FontWeight.SemiBold),
            color = if (ghost) tl.sub.copy(alpha = 0.55f) else tl.ink)
        if (caret) Caret(true, Modifier.padding(start = 1.dp))
    }
}

/** The number as four slots: filled ones in ink, the next one outlined in ink, the rest in the rule colour. */
@Composable
private fun DigitSlots(digits: String, ghost: Boolean, active: Boolean) {
    val tl = LocalTl.current
    Row(horizontalArrangement = Arrangement.spacedBy(3.dp)) {
        for (i in 0 until JoinEntry.PAIR_DIGITS) {
            val digit = digits.getOrNull(i)
            val next = active && i == digits.length
            Box(Modifier.size(width = 24.dp, height = 40.dp)
                .background(if (digit != null && !ghost) tl.soft else tl.surf, Radii.control)
                .border(if (next) 1.5.dp else 1.dp, if (next) tl.ink else if (digit != null && !ghost) tl.soft else tl.rule, Radii.control),
                contentAlignment = Alignment.Center) {
                if (digit != null) Text(digit.toString(), style = TlType.mono.copy(fontSize = 17.sp, fontWeight = FontWeight.SemiBold),
                    color = if (ghost) tl.sub.copy(alpha = 0.55f) else tl.ink)
                else if (next) Caret(true)
            }
        }
    }
}

/**
 * The caret: a steady ink bar where the next character goes. It does not blink:
 * an endless animation would keep the screen from ever settling (UI tests wait
 * on that), and the outlined next slot already draws the eye.
 */
@Composable
private fun Caret(on: Boolean, modifier: Modifier = Modifier) {
    if (!on) return
    Box(modifier.size(width = 2.dp, height = 22.dp).background(LocalTl.current.ink))
}

/** An invitation or a join key in the field: what it is and its length, never its text. */
@Composable
private fun HeldChip(label: String, key: Boolean) {
    val tl = LocalTl.current
    Row(Modifier.background(tl.soft, Radii.control).heightIn(min = 40.dp).padding(horizontal = 10.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Icon(if (key) Icons.Outlined.Key else Icons.Outlined.Description, null, Modifier.size(18.dp), tint = tl.ink)
        Text("••••", style = TlType.mono.copy(fontSize = 16.sp), color = tl.sub)
        Text(label, style = TlType.body.copy(fontWeight = FontWeight.Medium), color = tl.ink)
    }
}

@Composable
internal fun HintLine(hint: Hint) {
    val tl = LocalTl.current
    val color = when (hint.tone) { HintTone.OK -> tl.ok; HintTone.BAD -> tl.bad; HintTone.WARN -> tl.warn; HintTone.QUIET -> tl.sub }
    Row(Modifier.padding(horizontal = 4.dp).semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite },
        verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        val shape = androidx.compose.foundation.shape.RoundedCornerShape(2.5.dp)
        Box(Modifier.padding(top = 5.dp).size(8.dp).then(
            if (hint.tone == HintTone.QUIET) Modifier.border(1.5.dp, color, shape) else Modifier.background(color, shape)))
        AnimatedContent(hint.text, transitionSpec = {
            (fadeIn(tween(160)) + slideInVertically { it / 3 }) togetherWith (fadeOut(tween(90)) + slideOutVertically { -it / 3 })
        }, label = "hint") { line ->
            Text(line, style = TlType.small, color = when (hint.tone) {
                HintTone.OK -> tl.ink; HintTone.BAD -> tl.bad; HintTone.WARN -> tl.warnText; HintTone.QUIET -> tl.sub
            })
        }
    }
}

@Composable
private fun QuietButton(text: String, enabled: Boolean, onClick: () -> Unit) {
    val tl = LocalTl.current
    Box(Modifier.heightIn(min = 48.dp).clip(Radii.control).border(1.dp, tl.rule, Radii.control)
        .clickable(enabled = enabled, role = androidx.compose.ui.semantics.Role.Button, onClick = onClick)
        .padding(horizontal = 16.dp), contentAlignment = Alignment.Center) {
        Text(text, style = TlType.body.copy(fontWeight = FontWeight.SemiBold), color = if (enabled) tl.ink else tl.sub)
    }
}

/** "or", between two hairlines: the field above, the other ways in below. */
@Composable
internal fun OrRule() {
    val tl = LocalTl.current
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        HorizontalDivider(Modifier.weight(1f), color = tl.rule)
        Text(JoinStrings.OR, style = TlType.small, color = tl.sub)
        HorizontalDivider(Modifier.weight(1f), color = tl.rule)
    }
}

/** One way in: an icon in a soft square, a title and a line, the whole row a button (the desktop's Intent row). */
@Composable
internal fun IntentRow(icon: ImageVector, title: String, sub: String, enabled: Boolean = true, onClick: () -> Unit) {
    val tl = LocalTl.current
    val press = remember { MutableInteractionSource() }
    val pressed by press.collectIsPressedAsState()
    Row(Modifier.fillMaxWidth().clickable(press, indication(), enabled = enabled, role = androidx.compose.ui.semantics.Role.Button,
            onClick = onClick).pressScale(pressed).heightIn(min = 64.dp).padding(horizontal = 16.dp, vertical = 12.dp)
        .alpha(if (enabled) 1f else 0.55f),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
        Box(Modifier.size(40.dp).background(tl.soft, Radii.control), contentAlignment = Alignment.Center) {
            Icon(icon, null, tint = tl.ink, modifier = Modifier.size(21.dp))
        }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = TlType.body.copy(fontWeight = FontWeight.SemiBold), color = tl.ink)
            Text(sub, style = TlType.small, color = tl.sub)
        }
        Icon(Icons.Outlined.ChevronRight, null, tint = tl.sub)
    }
}

@Composable
internal fun NameField(name: String, onName: (String) -> Unit, enabled: Boolean) {
    val tl = LocalTl.current
    val interaction = remember { MutableInteractionSource() }
    val focused by interaction.collectIsFocusedAsState()
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(JoinStrings.NAME, style = TlType.small, color = tl.sub, modifier = Modifier.padding(start = 4.dp))
        BasicTextField(name, onName, enabled = enabled, singleLine = true, interactionSource = interaction,
            textStyle = TlType.body.copy(color = tl.ink, fontSize = 16.sp), cursorBrush = SolidColor(tl.ink),
            keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, imeAction = ImeAction.Done),
            modifier = Modifier.fillMaxWidth().semantics { contentDescription = JoinStrings.NAME },
            decorationBox = { inner ->
                Box(Modifier.fillMaxWidth().heightIn(min = 52.dp).background(tl.surf, Radii.control)
                    .border(if (focused) 1.5.dp else 1.dp, if (focused) tl.ink else tl.rule, Radii.control)
                    .padding(horizontal = 14.dp), contentAlignment = Alignment.CenterStart) { inner() }
            })
    }
}

@Composable
private fun Details(text: String) {
    val tl = LocalTl.current
    Text("${JoinStrings.DETAILS}: $text", style = TlType.mono.copy(fontSize = 12.sp), color = tl.sub,
        modifier = Modifier.padding(horizontal = 4.dp))
}

/**
 * How this phone joins, chosen at join time: one of my devices, or temporary,
 * each with its one line. Two cards of equal weight, nothing preselected for a
 * code or a key. An invitation that says which shows it, set and not changeable
 * ([locked]), since the signature carries it.
 */
@Composable
internal fun JoinAsChoice(selected: JoinAs?, enabled: Boolean, locked: Boolean = false, onSelect: (JoinAs) -> Unit) {
    val tl = LocalTl.current
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(if (locked) JoinStrings.SET_BY_INVITATION else JoinStrings.JOIN_AS, style = TlType.small, color = tl.sub,
            modifier = Modifier.padding(start = 4.dp))
        Column(Modifier.selectableGroup(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            JoinAsCard(Icons.Outlined.Devices, JoinStrings.AS_MINE, JoinStrings.AS_MINE_SUB, selected == JoinAs.OWN_DEVICE, enabled, locked) { onSelect(JoinAs.OWN_DEVICE) }
            JoinAsCard(Icons.Outlined.Schedule, JoinStrings.AS_TEMP, JoinStrings.AS_TEMP_SUB, selected == JoinAs.TEMPORARY, enabled, locked) { onSelect(JoinAs.TEMPORARY) }
        }
    }
}

@Composable
private fun JoinAsCard(icon: ImageVector, title: String, sub: String, on: Boolean, enabled: Boolean, locked: Boolean, onClick: () -> Unit) {
    val tl = LocalTl.current
    val view = LocalView.current
    val border by animateColorAsState(if (on) tl.ink else tl.rule, tween(160), label = "as-border")
    val dot by animateFloatAsState(if (on) 1f else 0f, spring(dampingRatio = 0.55f, stiffness = Spring.StiffnessMedium), label = "as-dot")
    val press = remember { MutableInteractionSource() }
    val pressed by press.collectIsPressedAsState()
    Row(Modifier.fillMaxWidth().pressScale(pressed && !locked).clip(Radii.card).background(tl.surf, Radii.card)
        .border(if (on) 1.5.dp else 1.dp, border, Radii.card)
        .selectable(on, interactionSource = press, indication = indication(), enabled = enabled && !locked,
            role = androidx.compose.ui.semantics.Role.RadioButton) { tick(view); onClick() }
        .heightIn(min = 64.dp).padding(horizontal = 16.dp, vertical = 12.dp)
        .alpha(if (locked && !on) 0.45f else 1f),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
        // The intent row's face: a soft tile with the kind's icon, filled ink when chosen.
        Box(Modifier.size(40.dp).clip(Radii.control).background(if (on) tl.ink else tl.soft, Radii.control),
            contentAlignment = Alignment.Center) {
            Icon(icon, null, tint = if (on) tl.inv else tl.ink, modifier = Modifier.size(21.dp))
        }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = TlType.body.copy(fontWeight = FontWeight.SemiBold), color = tl.ink)
            Text(sub, style = TlType.small, color = tl.sub)
        }
        // The chosen mark at the right: a ring, and an ink dot that springs in when chosen.
        Box(Modifier.size(20.dp).border(1.5.dp, if (on) tl.ink else tl.sub, androidx.compose.foundation.shape.CircleShape),
            contentAlignment = Alignment.Center) {
            Box(Modifier.size(10.dp).graphicsLayer { scaleX = dot; scaleY = dot }
                .background(tl.ink, androidx.compose.foundation.shape.CircleShape))
        }
    }
}

/**
 * Joined as a temporary member and asking to be one of the owner's devices: the core's number
 * and this phone's short key, large, to match on the owner's screen, and the core's line word
 * for word. When the ask ends any other way than approved, the line says so and it stays temporary.
 */
@Composable
internal fun WaitingForApproval(approval: CoreJoinApproval?, available: Boolean = true, busy: Boolean = false,
    onMakeAvailable: () -> Unit = {}, onDone: () -> Unit) {
    val tl = LocalTl.current
    val waiting = approval == null || approval.state == CoreApprovalState.WAITING
    Column(Modifier.fillMaxWidth().panel().testTag("join-waiting")) {
        // The core's line leads, word for word; it already names the state, so a title is drawn
        // only when there is no line, or when the ask has ended.
        val line = approval?.line?.takeIf { it.isNotBlank() }
        Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            if (line == null || !waiting) Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                StatusDot(online = null, pulsing = waiting, size = 9.dp)
                Text(if (waiting) JoinStrings.WAITING_TITLE else JoinStrings.WAITING_ENDED, style = TlType.title, color = tl.ink,
                    modifier = Modifier.semantics { heading() })
            }
            if (line != null) Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                if (waiting) StatusDot(online = null, pulsing = true, size = 9.dp)
                Text(line, style = if (waiting) TlType.heading else TlType.body, color = tl.ink,
                    modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite; if (waiting) heading() })
            } else Text(JoinStrings.WAITING_SUB, style = TlType.body, color = tl.ink)
        }
        if (waiting && approval != null && approval.number > 0) {
            HorizontalDivider(color = tl.rule)
            Row(Modifier.fillMaxWidth().padding(20.dp), verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(20.dp)) {
                Text(approval.number.toString(), style = TlType.mono.copy(fontSize = 56.sp, fontWeight = FontWeight.SemiBold),
                    color = tl.ink, modifier = Modifier.semantics { contentDescription = JoinStrings.numberSpoken(approval.number) })
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(JoinStrings.THIS_PHONE, style = TlType.small, color = tl.sub)
                    Text(approval.deviceShort, style = TlType.mono.copy(fontSize = 17.sp, fontWeight = FontWeight.Medium), color = tl.ink)
                    if (approval.expiresAt > 0) Text(JoinStrings.askEnds(whenWords(approval.expiresAt)), style = TlType.small, color = tl.sub)
                }
            }
        }
        if (waiting) {
            HorizontalDivider(color = tl.rule)
            // The approval travels to this phone only while it is available: say so, and offer it.
            Text(if (available) JoinStrings.WAITING_NOTE else JoinStrings.WAITING_OFF, style = TlType.small,
                color = if (available) tl.sub else tl.warnText, modifier = Modifier.padding(horizontal = 20.dp, vertical = 14.dp))
        }
    }
    if (waiting && !available) PrimaryButton(JoinStrings.MAKE_AVAILABLE, busy, onClick = onMakeAvailable)
    if (waiting && !available) SecondaryButton(JoinStrings.DONE, onClick = onDone) else PrimaryButton(JoinStrings.DONE, onClick = onDone)
}

/**
 * Preview, then confirm (spec 6.1). Renders only the fields the core returned.
 * Join is offered only after a successful core preview whose `expired` flag is
 * false, and it hands back the very array that was previewed.
 */
@Composable
internal fun InvitationReview(core: TunlionCore, invitation: ByteArray, defaultName: String?, busy: Boolean,
    onJoin: (ByteArray, String) -> Unit) {
    val tl = LocalTl.current
    var result by remember(invitation) { mutableStateOf<InvitationPreviewResult?>(null) }
    var name by rememberSaveable { mutableStateOf(defaultName.orEmpty()) }
    LaunchedEffect(invitation) {
        result = null
        result = try { core.previewInvitation(invitation) }
        catch (cancelled: CancellationException) { throw cancelled }
        catch (_: Exception) { InvitationPreviewResult.Failed(CoreResult.Failure(CoreErrorKind.INTERNAL,
            "The invitation could not be previewed. Nothing was joined.")) }
    }
    AnimatedContent(result, transitionSpec = { (fadeIn(tween(220)) + scaleIn(initialScale = 0.97f)) togetherWith fadeOut(tween(120)) },
        contentKey = { it?.javaClass }, label = "review") { current ->
        Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
            when (current) {
                null -> Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    StatusDot(online = null, pulsing = true, size = 8.dp)
                    Text(JoinStrings.READING, style = TlType.small, color = tl.sub)
                }
                is InvitationPreviewResult.Failed -> Column(Modifier.fillMaxWidth().panel().padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(JoinStrings.PREVIEW_FAILED, style = TlType.body.copy(fontWeight = FontWeight.Medium), color = tl.bad,
                        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                    Text(current.failure.message, style = TlType.mono.copy(fontSize = 12.sp), color = tl.sub)
                }
                is InvitationPreviewResult.Previewed -> PreviewCard(current.preview)
            }
        }
    }
    val preview = (result as? InvitationPreviewResult.Previewed)?.preview
    if (preview == null || !preview.expired) {
        // The signed invitation says how this phone joins: shown as the same choice, set, never changeable here.
        when (preview?.relationship) {
            InvitationRelationship.OWN_DEVICE -> JoinAsChoice(JoinAs.OWN_DEVICE, enabled = false, locked = true) { }
            InvitationRelationship.TEMPORARY_WORKER -> JoinAsChoice(JoinAs.TEMPORARY, enabled = false, locked = true) { }
            else -> Unit
        }
        NameField(name, { name = it }, enabled = !busy)
        PrimaryButton(JoinStrings.JOIN, busy, enabled = preview != null && !preview.expired, onClick = {
            if (preview != null && !preview.expired) onJoin(invitation, name)
        })
    }
}

@Composable
private fun PreviewCard(facts: InvitationPreview) {
    val tl = LocalTl.current
    Column(Modifier.fillMaxWidth().panel().testTag("invitation-preview")) {
        Column(Modifier.padding(start = 18.dp, end = 18.dp, top = 18.dp, bottom = 14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(JoinStrings.invites(facts.ownerName), style = TlType.title, color = tl.ink, modifier = Modifier.semantics { heading() })
            Text(when (facts.relationship) {
                InvitationRelationship.OWN_DEVICE -> JoinStrings.AS_OWN
                InvitationRelationship.OTHER_PERSON -> JoinStrings.AS_PERSON
                InvitationRelationship.TEMPORARY_WORKER -> JoinStrings.asTemporary(whenWords(facts.expires))
                InvitationRelationship.ORDINARY_PAIR -> JoinStrings.AS_PAIRED
                InvitationRelationship.UNKNOWN -> JoinStrings.AS_UNKNOWN
            }, style = TlType.body, color = tl.sub)
        }
        HorizontalDivider(color = tl.rule)
        FactRow(JoinStrings.CAN, if (facts.requestedCapabilities.isEmpty()) JoinStrings.CAN_NOTHING
            else facts.requestedCapabilities.joinToString("\n") { capabilityWords(it) })
        FactRow(JoinStrings.ENDS, whenWords(facts.expires), accent = !facts.expired)
        FactRow(JoinStrings.OFFLINE, spanWords(facts.maxOffline))
        FactRow(JoinStrings.USES, when {
            facts.reusable -> "More than once"
            facts.maxUses == 1L -> "Once"
            facts.maxUses != null -> "${facts.maxUses} times"
            else -> "Not stated"
        })
        if (facts.expired) {
            HorizontalDivider(color = tl.rule)
            Text(JoinStrings.ended(whenWords(facts.expires), facts.ownerName), style = TlType.body, color = tl.bad,
                modifier = Modifier.padding(18.dp).semantics { liveRegion = LiveRegionMode.Polite })
        } else {
            Text(JoinStrings.SIGNED, style = TlType.small, color = tl.sub,
                modifier = Modifier.padding(start = 18.dp, end = 18.dp, bottom = 16.dp, top = 4.dp))
        }
    }
}

/** A label and its value on one line, the desktop's dense fact row. */
@Composable
private fun FactRow(label: String, value: String, accent: Boolean = false) {
    val tl = LocalTl.current
    Row(Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 10.dp), horizontalArrangement = Arrangement.spacedBy(16.dp)) {
        Text(label, style = TlType.small, color = tl.sub, modifier = Modifier.width(118.dp).padding(top = 1.dp))
        if (accent) TimeBadge(value)
        else Text(value, style = TlType.body.copy(fontWeight = FontWeight.Medium), color = tl.ink, modifier = Modifier.weight(1f))
    }
}

/** True while the clipboard holds text. Reads only the description, so Android shows no "pasted" notice until Paste. */
@Composable
private fun rememberClipboardText(context: Context): Boolean {
    val manager = remember { context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager }
    fun has() = try {
        manager?.hasPrimaryClip() == true && manager.primaryClipDescription?.let {
            it.hasMimeType("text/*") } == true
    } catch (_: Exception) { false }
    var present by remember { mutableStateOf(has()) }
    DisposableEffect(manager) {
        val listener = ClipboardManager.OnPrimaryClipChangedListener { present = has() }
        manager?.addPrimaryClipChangedListener(listener)
        onDispose { manager?.removePrimaryClipChangedListener(listener) }
    }
    // Copied in another app while this screen was away: look again when it comes back.
    val lifecycle = androidx.lifecycle.compose.LocalLifecycleOwner.current.lifecycle
    LaunchedEffect(lifecycle) {
        lifecycle.repeatOnLifecycle(androidx.lifecycle.Lifecycle.State.RESUMED) { present = has() }
    }
    return present
}

private fun readClipboard(context: Context): String? = try {
    val manager = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
    manager?.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(context)?.toString()
} catch (_: Exception) { null }

/** Memory guard for the picker only. The core alone decides whether the bytes are an invitation. */
private const val INVITATION_READ_LIMIT = 1 shl 20

internal fun readInvitationFile(context: Context, uri: android.net.Uri): ByteArray {
    val input = checkNotNull(context.contentResolver.openInputStream(uri)) { "The selected file is not readable" }
    return input.use { stream ->
        val out = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(8 * 1024)
        while (true) {
            val count = stream.read(buffer)
            if (count < 0) break
            out.write(buffer, 0, count)
            check(out.size() <= INVITATION_READ_LIMIT) { "The selected file is too large to read" }
        }
        out.toByteArray()
    }
}
