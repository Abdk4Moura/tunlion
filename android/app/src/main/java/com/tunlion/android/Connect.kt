package com.tunlion.android

import androidx.compose.animation.*
import androidx.compose.animation.core.*
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.testTag
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** Every string of the Connect screens, one table (spec §23). */
internal object ConnectStrings {
    const val TITLE = "Connect a device or share access"
    // The CLI's "An unattended device" (add --for runner): an invitation a device claims on its
    // own. A real join key (tlk_, `join-key create`) is not made on this phone.
    const val KEY = "An unattended device"
    const val KEY_SUB = "It claims the invitation on its own, as a temporary member."
    const val FIELD_LABEL = "Paste or type a code"
    const val SHOW = "Show a code for another device"
    const val MORE = "More ways"
    const val FEWER = "Fewer ways"
    const val ADD_COMMAND = "tunlion add"
    const val JOIN_KEY = "Make a join key"
    const val JOIN_KEY_SUB = "A key any of your machines can join with. Made on a computer of yours:"
    const val JOIN_KEY_COMMAND = "tunlion join-key create"
    // Why this phone can't show a code, by where it stands (PhoneRole), in one line.
    const val VERSION_TITLE = "Codes are made on a computer for now"
    const val WHY_VERSION = "This version can't make codes yet. On a computer of yours, run:"
    const val APPROVE_TITLE = "This phone approves new devices"
    const val WHY_APPROVE = "New devices are added from the device you set up first; this phone approves them when they ask. There, run:"
    const val ELSEWHERE_TITLE = "New devices are added from another device"
    const val WHY_JOINED = "This phone joined through another device, so it can't sign a code. On the device you set up first, run:"
    const val SET_UP_KEY = "Approve your devices from this phone"
    const val SET_UP_KEY_SUB = "Set up an owner key in this phone's chip, with your recovery words."
    const val SET_UP_PHONE = "Set up this phone as my first device"
    const val SET_UP_PHONE_SUB = "Your identity is made here and stays here."
    const val WHOSE = "Is it yours, or someone else's?"
    const val MINE = "Mine"
    const val MINE_SUB = "A laptop, a server or another phone of yours."
    const val THEIRS = "Someone else's"
    const val THEIRS_SUB = "They get only what you choose, until a time you pick."
    const val UNTIL = "Until when?"
    const val OWN_TITLE = "Add one of your devices"
    const val PERSON_TITLE = "Share with someone"
    const val KEY_TITLE = "An unattended device"
    fun runThere() = "On the other device, run this, then enter the code or scan the QR:"
    const val COMMAND = "tunlion join"
    fun endsIn(left: Long): String = when {
        left >= 2 * 86_400 - 3_600 -> "Ends in ${(left + 3_600) / 86_400} days"
        left >= 3_600 -> "Ends in ${left / 3_600} h ${(left % 3_600) / 60} min"
        else -> "Ends in ${left / 60}:${(left % 60).toString().padStart(2, '0')}"
    }
    const val RUN_THERE_INVITATION = "On the other device, scan the QR, or send this invitation there and run:"
    const val COPY_INVITATION = "Copy invitation"
    const val SEND_INVITATION = "Send"
    const val WAITING_OWN = "Waiting for your device…"
    const val ASK_YES = "Yes, it's mine"
    const val ASK_NO = "No"
    const val WAITING_PERSON = "Waiting for them to join…"
    const val WAITING_KEY = "Waiting for the first device to use it…"
    fun joined(name: String) = "$name joined"
    const val JOINED_SUB = "It's on your Home now."
    const val EXPIRED = "This code has ended. Nothing can join with it."
    const val NEW_CODE = "Make a new code"
    const val DONE = "Done"
    const val CANCEL = "Stop sharing"
    fun failed(reason: String) = "Couldn't make a code: $reason. Nothing was shared."
    const val TRY_AGAIN = "Try again"
    const val PERSON_CAN = "They can send you files."
    const val KEY_CAN = "Each device that uses it joins with files only, until the key ends."
    const val LENGTH = "How long"
    const val COPY = "Copy"
    const val COPIED = "Copied"
}

/**
 * Connect, below the field: the other reason to open it. One primary button
 * (show a code for another device), which is always there; when this phone
 * can't make a code it says why in one line, with where it can be done. The
 * rarely needed ways stay behind "More ways".
 */
@Composable
internal fun ConnectTail(offer: IncomingOffer, busy: Boolean, invitationsSupported: Boolean, pickFile: () -> Unit,
    onShowCode: () -> Unit, onUnattended: () -> Unit, onSetUpKey: () -> Unit, onSetUpPhone: () -> Unit) {
    val tl = LocalTl.current
    var more by rememberSaveable { mutableStateOf(false) }
    Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.padding(horizontal = 4.dp)) {
        Icon(Icons.Outlined.QrCode2, null, Modifier.size(18.dp).padding(top = 1.dp), tint = tl.sub)
        Text(JoinStrings.QR, style = TlType.small, color = tl.sub)
    }
    OrRule()
    val canShow = offer == IncomingOffer.MAKE_CODES
    // Never a dead primary action: the button where this phone can make a code, else what it does instead.
    when (offer) {
        IncomingOffer.MAKE_CODES -> PrimaryButton(ConnectStrings.SHOW, enabled = !busy, onClick = onShowCode)
        IncomingOffer.SET_UP_PHONE -> Column(Modifier.fillMaxWidth().panel()) {
            IntentRow(Icons.Outlined.PhoneAndroid, ConnectStrings.SET_UP_PHONE, ConnectStrings.SET_UP_PHONE_SUB, onClick = onSetUpPhone)
        }
        IncomingOffer.LOADING -> Unit
        else -> Column(Modifier.fillMaxWidth().panel().testTag("why-no-code")) {
            val (title, line) = noCodeRow(offer)
            InfoRow(if (offer == IncomingOffer.APPROVE) Icons.Outlined.Fingerprint else Icons.Outlined.Devices, title, line)
            Box(Modifier.padding(start = 16.dp, end = 16.dp, bottom = 14.dp)) { CommandLine(ConnectStrings.ADD_COMMAND) }
            if (offer == IncomingOffer.SET_UP_KEY) {
                Hairline()
                IntentRow(Icons.Outlined.Fingerprint, ConnectStrings.SET_UP_KEY, ConnectStrings.SET_UP_KEY_SUB, onClick = onSetUpKey)
            }
        }
    }
    Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
        QuietLink(if (more) ConnectStrings.FEWER else ConnectStrings.MORE, Modifier.semantics { stateDescription = if (more) "open" else "closed" }) { more = !more }
    }
    // Only ways that work in this build; nothing is shown disabled.
    AnimatedVisibility(more, enter = fadeIn(tween(160)) + expandVertically(), exit = fadeOut(tween(100)) + shrinkVertically()) {
        Column(Modifier.fillMaxWidth().panel()) {
            if (invitationsSupported) {
                IntentRow(Icons.Outlined.FileOpen, JoinStrings.FILE, JoinStrings.FILE_SUB, enabled = !busy, onClick = pickFile)
                Hairline()
            }
            if (canShow) {
                IntentRow(Icons.Outlined.Dns, ConnectStrings.KEY, ConnectStrings.KEY_SUB, enabled = !busy, onClick = onUnattended)
                Hairline()
            }
            InfoRow(Icons.Outlined.Key, ConnectStrings.JOIN_KEY, ConnectStrings.JOIN_KEY_SUB)
            Box(Modifier.padding(start = 16.dp, end = 16.dp, bottom = 14.dp)) { CommandLine(ConnectStrings.JOIN_KEY_COMMAND) }
        }
    }
}

/** Where this phone can't make a code: what happens instead, as a title and one line. */
internal fun noCodeRow(offer: IncomingOffer): Pair<String, String> = when (offer) {
    IncomingOffer.APPROVE -> ConnectStrings.APPROVE_TITLE to ConnectStrings.WHY_APPROVE
    IncomingOffer.SET_UP_KEY, IncomingOffer.ELSEWHERE -> ConnectStrings.ELSEWHERE_TITLE to ConnectStrings.WHY_JOINED
    else -> ConnectStrings.VERSION_TITLE to ConnectStrings.WHY_VERSION
}

/** "Show a code for another device": the one question, whose device it is. */
@Composable
internal fun WhoseScreen(onMine: () -> Unit, onTheirs: (Long) -> Unit) {
    val tl = LocalTl.current
    var theirs by rememberSaveable { mutableStateOf(false) }
    // Back from "Until when?" returns to the question, not out of it.
    androidx.activity.compose.BackHandler(enabled = theirs) { theirs = false }
    Text(if (theirs) ConnectStrings.UNTIL else ConnectStrings.WHOSE, style = TlType.display, color = tl.ink,
        modifier = Modifier.semantics { heading() })
    if (!theirs) {
        Column(Modifier.fillMaxWidth().panel()) {
            IntentRow(Icons.Outlined.Devices, ConnectStrings.MINE, ConnectStrings.MINE_SUB, onClick = onMine)
            Hairline()
            IntentRow(Icons.Outlined.PersonAdd, ConnectStrings.THEIRS, ConnectStrings.THEIRS_SUB) { theirs = true }
        }
    } else {
        Text(ConnectStrings.PERSON_CAN, style = TlType.body, color = tl.sub)
        Column(Modifier.fillMaxWidth().panel()) {
            LENGTHS.forEachIndexed { i, (label, secs) ->
                if (i > 0) Hairline()
                IntentRow(Icons.Outlined.Schedule, label, lengthLine(secs)) { onTheirs(secs) }
            }
        }
    }
}

private fun lengthLine(secs: Long) = when (secs) {
    0L -> "Until midnight tonight"
    3_600L -> "For the next hour"
    else -> "For the next ${secs / 86_400} days"
}

/** A thing this phone does not do here, not a button: an icon, a title and a line. */
@Composable
private fun InfoRow(icon: ImageVector, title: String, sub: String) {
    val tl = LocalTl.current
    Row(Modifier.fillMaxWidth().heightIn(min = 64.dp).padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
        Box(Modifier.size(40.dp).background(tl.soft, Radii.control), contentAlignment = Alignment.Center) {
            Icon(icon, null, tint = tl.ink, modifier = Modifier.size(21.dp))
        }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = TlType.body.copy(fontWeight = FontWeight.SemiBold), color = tl.ink)
            Text(sub, style = TlType.small, color = tl.sub)
        }
    }
}

/** A command to run elsewhere, in mono with a quiet Copy (requests-ux-spec 2.6). Never a secret. */
@Composable
internal fun CommandLine(command: String) {
    val tl = LocalTl.current
    val context = androidx.compose.ui.platform.LocalContext.current
    val view = LocalView.current
    var copied by remember { mutableStateOf(false) }
    LaunchedEffect(copied) { if (copied) { delay(1400); copied = false } }
    Row(Modifier.fillMaxWidth().background(tl.soft, Radii.control).padding(start = 12.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Text(command, style = TlType.mono.copy(fontSize = 15.sp), color = tl.ink, modifier = Modifier.weight(1f))
        Box(Modifier.heightIn(min = 48.dp).clip(Radii.control).clickable(role = androidx.compose.ui.semantics.Role.Button) {
            val manager = context.getSystemService(android.content.Context.CLIPBOARD_SERVICE) as? android.content.ClipboardManager
            manager?.setPrimaryClip(android.content.ClipData.newPlainText("tunlion", command))
            copied = true; tick(view, strong = true)
        }.semantics { contentDescription = "Copy $command" }.padding(horizontal = 14.dp), contentAlignment = Alignment.Center) {
            Text(if (copied) ConnectStrings.COPIED else ConnectStrings.COPY, color = if (copied) tl.ok else tl.sub,
                style = TlType.small.copy(fontWeight = FontWeight.SemiBold))
        }
    }
}

/**
 * Showing a code: large and monospace (read across a room), a countdown, a
 * QR for the other device's camera, and the one command to run there. A code
 * is not a secret key and the command carries no secret: it is `tunlion join`,
 * which asks for the code. Live: waiting turns into "{name} joined" with the
 * device's face settling in.
 */
@Composable
internal fun InviteScreen(core: TunlionCore, kind: CoreInviteKind, chosenLength: Long? = null, onDone: () -> Unit) {
    val tl = LocalTl.current
    val view = LocalView.current
    var attempt by remember { mutableIntStateOf(0) }
    var invite by remember { mutableStateOf<CoreInvite?>(null) }
    var failure by remember { mutableStateOf<String?>(null) }
    var joined by remember { mutableStateOf<CoreDevice?>(null) }
    var expired by remember { mutableStateOf(false) }
    var asking by remember { mutableStateOf<CoreInviteEnd.Asking?>(null) }
    var length by remember { mutableStateOf(LENGTHS.firstOrNull { it.second == chosenLength } ?: LENGTHS[0]) }
    LaunchedEffect(attempt, length) {
        invite = null; failure = null; joined = null; expired = false; asking = null
        when (val r = core.invite(kind, length.second)) {
            is CoreInviteResult.Made -> {
                invite = r.invite
                // One of my devices asks once (its name and key); the answer is the person's, below.
                while (joined == null && !expired && failure == null) {
                    when (val w = core.waitInvite()) {
                        is CoreInviteEnd.Joined -> { asking = null; joined = w.device; tick(view, strong = true) }
                        is CoreInviteEnd.Asking -> asking = w
                        is CoreInviteEnd.Ended -> { asking = null; failure = w.message.trimEnd('.') }
                        CoreInviteEnd.Expired -> { asking = null; expired = true }
                    }
                }
            }
            is CoreInviteResult.Failed -> failure = inviteFailureReason(r.failure)
        }
    }
    Text(when (kind) {
        CoreInviteKind.OWN_DEVICE -> ConnectStrings.OWN_TITLE
        CoreInviteKind.PERSON -> ConnectStrings.PERSON_TITLE
        CoreInviteKind.JOIN_KEY -> ConnectStrings.KEY_TITLE
    }, style = TlType.display, color = tl.ink, modifier = Modifier.semantics { heading() })
    if (kind != CoreInviteKind.OWN_DEVICE && chosenLength == null) {
        Text(if (kind == CoreInviteKind.PERSON) ConnectStrings.PERSON_CAN else ConnectStrings.KEY_CAN, style = TlType.body, color = tl.sub)
        // The lengths the desktop offers (length.rs), the first preselected; never "no end".
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            SectionLabel(ConnectStrings.LENGTH, Modifier.padding(start = 4.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                LENGTHS.forEach { option ->
                    val on = length == option
                    Box(Modifier.heightIn(min = 40.dp).clip(Radii.control).background(if (on) tl.ink else tl.surf, Radii.control)
                        .border(1.dp, if (on) tl.ink else tl.rule, Radii.control)
                        .clickable(role = androidx.compose.ui.semantics.Role.RadioButton) { length = option }
                        .semantics { selected = on }.padding(horizontal = 12.dp), contentAlignment = Alignment.Center) {
                        Text(option.first, style = TlType.small.copy(fontWeight = FontWeight.SemiBold), color = if (on) tl.inv else tl.ink)
                    }
                }
            }
        }
    }
    val scope = rememberCoroutineScope()
    AnimatedContent(Triple(joined != null, expired, failure != null), transitionSpec = {
        (fadeIn(tween(220)) + scaleIn(initialScale = 0.96f)) togetherWith fadeOut(tween(120))
    }, label = "invite") { (isJoined, isExpired, isFailed) ->
        Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
            when {
                isJoined -> joined?.let { JoinedCard(it, onDone) }
                isExpired -> {
                    Text(ConnectStrings.EXPIRED, style = TlType.body, color = tl.ink)
                    PrimaryButton(ConnectStrings.NEW_CODE, onClick = { attempt++ })
                }
                isFailed -> {
                    Text(ConnectStrings.failed(failure.orEmpty()), style = TlType.body, color = tl.ink)
                    PrimaryButton(ConnectStrings.TRY_AGAIN, onClick = { attempt++ })
                }
                asking != null -> asking?.let { q -> AskCard(q) { yes -> asking = null; scope.launch { core.answerInvite(yes) } } }
                else -> invite?.let { CodeCard(it, kind) } ?: Row(verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    StatusDot(online = null, pulsing = true, size = 8.dp)
                    Text("Making a code…", style = TlType.small, color = tl.sub)
                }
            }
        }
    }
    if (joined == null) QuietLink(ConnectStrings.CANCEL, Modifier.fillMaxWidth()) { scope.launch { core.endInvite(); onDone() } }
}

private val LENGTHS = listOf("1 hour" to 3_600L, "Today" to 0L, "7 days" to 604_800L, "30 days" to 2_592_000L)

/**
 * Why a code could not be made, as one fragment for [ConnectStrings.failed].
 * A timeout or a connection failure says just that: it never claims the
 * code was mistyped, already used or expired, because the other side said
 * none of those. Anything else is the core's own typed reason.
 */
internal fun inviteFailureReason(failure: CoreResult.Failure): String = when (failure.kind) {
    CoreErrorKind.UNREACHABLE, CoreErrorKind.NETWORK -> "the other device did not answer in time"
    else -> failure.message.trimEnd('.')
}

/**
 * A spoken code at code size, breaking only at its hyphens: each piece
 * (word or number, with its dash) never splits mid-word, however narrow
 * the phone. Read aloud it is one code, digits spaced for the ear.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun SpokenCode(code: String, modifier: Modifier = Modifier) {
    val tl = LocalTl.current
    val pieces = code.split('-').filter { it.isNotEmpty() }
    FlowRow(modifier.fillMaxWidth().semantics(mergeDescendants = true) {
        contentDescription = "Code ${code.toList().joinToString(" ")}"
    }, horizontalArrangement = Arrangement.Center, verticalArrangement = Arrangement.spacedBy(2.dp)) {
        pieces.forEachIndexed { i, piece ->
            Text(if (i == 0) piece else "-$piece", style = TlType.code, color = tl.ink, softWrap = false)
        }
    }
}

@Composable
private fun CodeCard(invite: CoreInvite, kind: CoreInviteKind) {
    val tl = LocalTl.current
    var now by remember { mutableLongStateOf(System.currentTimeMillis() / 1000) }
    LaunchedEffect(invite) { while (true) { now = System.currentTimeMillis() / 1000; delay(1000) } }
    val left = (invite.expiresAt - now).coerceAtLeast(0)
    Column(Modifier.fillMaxWidth().soft().padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(14.dp)) {
        // A spoken code is read across a room; a signed invitation is too long to read, so it is
        // scanned, or copied and sent. It is a credential: never logged, shared only by the person.
        val spoken = invite.code.length <= 40
        if (spoken) SpokenCode(invite.code)
        Text(ConnectStrings.endsIn(left), style = TlType.small, color = tl.sub)
        QrCode(invite.qr, Modifier.size(if (spoken) 196.dp else 260.dp).clip(Radii.control).background(Color.White).padding(10.dp))
        Text(if (spoken) ConnectStrings.runThere() else ConnectStrings.RUN_THERE_INVITATION, style = TlType.small, color = tl.sub, textAlign = TextAlign.Center)
        Text(ConnectStrings.COMMAND, style = TlType.mono.copy(fontSize = 16.sp), color = tl.ink,
            modifier = Modifier.background(tl.soft, Radii.control).padding(horizontal = 12.dp, vertical = 6.dp))
        if (!spoken) ShareInvitation(invite.code)
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            StatusDot(online = null, pulsing = true, size = 8.dp)
            Text(when (kind) {
                CoreInviteKind.OWN_DEVICE -> ConnectStrings.WAITING_OWN
                CoreInviteKind.PERSON -> ConnectStrings.WAITING_PERSON
                CoreInviteKind.JOIN_KEY -> ConnectStrings.WAITING_KEY
            }, style = TlType.small, color = tl.sub, modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
        }
    }
}

/** The core's question for a device that took the code: compare its name and key, then answer. */
@Composable
private fun AskCard(question: CoreInviteEnd.Asking, onAnswer: (Boolean) -> Unit) {
    val tl = LocalTl.current
    Column(Modifier.fillMaxWidth().soft().padding(24.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        question.lines.forEach { line ->
            Text(line.trim(), style = if (line.startsWith("  ")) TlType.mono else TlType.body, color = tl.ink)
        }
        PrimaryButton(ConnectStrings.ASK_YES, onClick = { onAnswer(true) })
        QuietLink(ConnectStrings.ASK_NO, Modifier.fillMaxWidth()) { onAnswer(false) }
    }
}

/** Copy or send a signed invitation: the person's own act, through the system's own sheet. */
@Composable
private fun ShareInvitation(text: String) {
    val tl = LocalTl.current
    val context = androidx.compose.ui.platform.LocalContext.current
    val view = LocalView.current
    var copied by remember { mutableStateOf(false) }
    LaunchedEffect(copied) { if (copied) { delay(1400); copied = false } }
    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        listOf(if (copied) ConnectStrings.COPIED else ConnectStrings.COPY_INVITATION, ConnectStrings.SEND_INVITATION).forEachIndexed { i, label ->
            Box(Modifier.heightIn(min = 44.dp).clip(Radii.control).border(1.dp, tl.rule, Radii.control)
                .clickable(role = androidx.compose.ui.semantics.Role.Button) {
                    if (i == 0) {
                        val manager = context.getSystemService(android.content.Context.CLIPBOARD_SERVICE) as? android.content.ClipboardManager
                        val clip = android.content.ClipData.newPlainText("tunlion invitation", text)
                        // Marked sensitive so the system's clipboard preview does not show it (Android 13+).
                        clip.description.extras = android.os.PersistableBundle().apply { putBoolean("android.content.extra.IS_SENSITIVE", true) }
                        manager?.setPrimaryClip(clip); copied = true; tick(view, strong = true)
                    } else {
                        context.startActivity(android.content.Intent.createChooser(android.content.Intent(android.content.Intent.ACTION_SEND)
                            .setType("text/plain").putExtra(android.content.Intent.EXTRA_TEXT, text), null)
                            .addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK))
                    }
                }.padding(horizontal = 16.dp), contentAlignment = Alignment.Center) {
                Text(label, style = TlType.small.copy(fontWeight = FontWeight.SemiBold), color = if (i == 0 && copied) tl.ok else tl.ink)
            }
        }
    }
}

/** The arrival: the new device's face drops in on a spring, then its name. */
@Composable
private fun JoinedCard(device: CoreDevice, onDone: () -> Unit) {
    val tl = LocalTl.current
    val land = remember { Animatable(0f) }
    LaunchedEffect(device.id) { land.animateTo(1f, spring(dampingRatio = 0.5f, stiffness = 260f)) }
    Column(Modifier.fillMaxWidth().soft().padding(28.dp), horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Box(Modifier.graphicsLayer { scaleX = 0.6f + 0.4f * land.value; scaleY = scaleX; alpha = land.value; translationY = (1f - land.value) * -40f }) {
            DeviceGlyph(device, size = 64.dp)
        }
        Text(ConnectStrings.joined(device.name), style = TlType.title, color = tl.ink,
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
        Text(ConnectStrings.JOINED_SUB, style = TlType.small, color = tl.sub)
    }
    PrimaryButton(ConnectStrings.DONE, onClick = onDone)
}

/** A QR code drawn from the core's payload, in ink on white so every camera reads it. */
@Composable
internal fun QrCode(payload: String, modifier: Modifier) {
    val matrix = remember(payload) { qrMatrix(payload) }
    Canvas(modifier) {
        val n = matrix.size
        val cell = size.minDimension / n
        for (y in 0 until n) for (x in 0 until n) if (matrix[y][x])
            drawRect(Color.Black, Offset(x * cell, y * cell), Size(cell + 0.5f, cell + 0.5f))
    }
}

private fun qrMatrix(payload: String): Array<BooleanArray> {
    val bits = com.google.zxing.qrcode.QRCodeWriter().encode(payload, com.google.zxing.BarcodeFormat.QR_CODE, 0, 0,
        mapOf(com.google.zxing.EncodeHintType.MARGIN to 0, com.google.zxing.EncodeHintType.ERROR_CORRECTION to
            com.google.zxing.qrcode.decoder.ErrorCorrectionLevel.M))
    return Array(bits.height) { y -> BooleanArray(bits.width) { x -> bits.get(x, y) } }
}
