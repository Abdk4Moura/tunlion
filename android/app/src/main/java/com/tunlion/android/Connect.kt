package com.tunlion.android

import androidx.compose.animation.*
import androidx.compose.animation.core.*
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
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
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay

/** Every string of the Connect screens, one table (spec §23). */
internal object ConnectStrings {
    const val TITLE = "Connect a device or share access"
    const val LEAD = "Which way? One device makes a code, the other enters it and joins."
    const val IN_TITLE = "Another device joins"
    const val IN_SUB = "This phone makes the code. The other device enters it."
    const val IN_SPOKEN = "Another device joins through this phone"
    const val IN_ELSEWHERE = "This phone can't make codes yet. Make one on a computer of yours instead:"
    const val ADD_COMMAND = "tunlion add"
    const val OUT_TITLE = "This phone joins"
    const val OUT_SUB = "Another device made a code, a join key or an invitation."
    const val OUT_SPOKEN = "This phone joins another device"
    const val COPY = "Copy"
    const val COPIED = "Copied"
    const val OWN = "Add one of my devices"
    const val OWN_SUB = "A laptop, a server or another phone of yours."
    const val PERSON = "Share with someone"
    const val PERSON_SUB = "They get only what you choose, until a time you pick."
    // The CLI's "An unattended device" (add --for runner): an invitation a device claims on its
    // own. A real join key (tlk_, `join-key create`) is not made on this phone.
    const val KEY = "An unattended device"
    const val KEY_SUB = "It claims the invitation on its own, as a temporary member."
    const val HAVE = "I have a code or an invitation"
    const val HAVE_SUB = "Join this phone to someone's devices."
    const val OWN_TITLE = "Add one of your devices"
    const val PERSON_TITLE = "Share with someone"
    const val KEY_TITLE = "An unattended device"
    fun runThere() = "On the other device, run this, then enter the code or scan the QR:"
    const val COMMAND = "tunlion join"
    fun endsIn(m: Int, s: Int) = "Ends in $m:${s.toString().padStart(2, '0')}"
    const val WAITING_OWN = "Waiting for your device…"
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
}

/**
 * Connect a device: the two directions side by side, with the same weight as
 * the desktop's Connect sheet. Each panel draws which way the join goes, then
 * the intents in the main menu's own words. This phone makes the code (another
 * device joins through it), or another device made one (this phone joins).
 */
@Composable
internal fun ConnectChooser(canInvite: Boolean, onPick: (CoreInviteKind) -> Unit, onHaveCode: () -> Unit) {
    val tl = LocalTl.current
    Column(verticalArrangement = Arrangement.spacedBy(Sp.s8)) {
        Text(ConnectStrings.TITLE, style = TlType.display, color = tl.ink, modifier = Modifier.semantics { heading() })
        Text(ConnectStrings.LEAD, style = TlType.body, color = tl.sub)
    }
    DirectionPanel(incoming = true, title = ConnectStrings.IN_TITLE, sub = ConnectStrings.IN_SUB) {
        if (canInvite) {
            IntentRow(Icons.Outlined.Devices, ConnectStrings.OWN, ConnectStrings.OWN_SUB) { onPick(CoreInviteKind.OWN_DEVICE) }
            Hairline()
            IntentRow(Icons.Outlined.PersonAdd, ConnectStrings.PERSON, ConnectStrings.PERSON_SUB) { onPick(CoreInviteKind.PERSON) }
            Hairline()
            IntentRow(Icons.Outlined.Dns, ConnectStrings.KEY, ConnectStrings.KEY_SUB) { onPick(CoreInviteKind.JOIN_KEY) }
        } else {
            // Said where it can be done instead, with the one command (spec 11: a command only when the fix is elsewhere).
            Column(Modifier.padding(horizontal = 16.dp, vertical = 14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(ConnectStrings.IN_ELSEWHERE, style = TlType.small, color = tl.sub)
                CommandLine(ConnectStrings.ADD_COMMAND)
            }
        }
    }
    DirectionPanel(incoming = false, title = ConnectStrings.OUT_TITLE, sub = ConnectStrings.OUT_SUB) {
        IntentRow(Icons.Outlined.Password, ConnectStrings.HAVE, ConnectStrings.HAVE_SUB, onClick = onHaveCode)
    }
}

/** One direction: its drawing, its name and line, then its rows. */
@Composable
private fun DirectionPanel(incoming: Boolean, title: String, sub: String, rows: @Composable ColumnScope.() -> Unit) {
    val tl = LocalTl.current
    Column(Modifier.fillMaxWidth().panel()) {
        Row(Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 14.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(title, style = TlType.heading, color = tl.ink, modifier = Modifier.semantics { heading() })
                Text(sub, style = TlType.small, color = tl.sub)
            }
            DirectionDiagram(incoming, Modifier.size(width = 108.dp, height = 44.dp))
        }
        HorizontalDivider(color = tl.rule)
        rows()
    }
}

/**
 * Which way a join goes, drawn: this phone (the mark's block on it) and another
 * device, and a short run of ink from the one that holds the code to the one
 * that joins. It runs once as the screen opens, then rests; with animations
 * off it is drawn at rest.
 */
@Composable
internal fun DirectionDiagram(incoming: Boolean, modifier: Modifier = Modifier) {
    val tl = LocalTl.current
    val reduced = LocalReducedMotion.current
    val run = remember { Animatable(if (reduced) 1f else 0f) }
    LaunchedEffect(Unit) {
        if (!reduced) { delay(if (incoming) 180 else 320); run.animateTo(1f, tween(760, easing = FastOutSlowInEasing)) }
    }
    Canvas(modifier.semantics { contentDescription = if (incoming) ConnectStrings.IN_SPOKEN else ConnectStrings.OUT_SPOKEN }) {
        val u = size.height / 44f
        val stroke = 1.6f * u
        // This phone, at the left: a slim body with the mark's accent block.
        val phone = androidx.compose.ui.geometry.Rect(Offset(2f * u, 4f * u), Size(20f * u, 36f * u))
        drawRoundRect(tl.ink, phone.topLeft, phone.size, androidx.compose.ui.geometry.CornerRadius(4f * u),
            style = androidx.compose.ui.graphics.drawscope.Stroke(stroke))
        drawRect(tl.acc, Offset(phone.center.x - 3f * u, phone.bottom - 13f * u), Size(6f * u, 9f * u))
        // Another device, at the right: a laptop's screen and base.
        val right = size.width - 2f * u
        val screen = androidx.compose.ui.geometry.Rect(Offset(right - 36f * u, 8f * u), Size(32f * u, 22f * u))
        drawRoundRect(tl.ink, screen.topLeft, screen.size, androidx.compose.ui.geometry.CornerRadius(3f * u),
            style = androidx.compose.ui.graphics.drawscope.Stroke(stroke))
        drawLine(tl.ink, Offset(right - 40f * u, 34f * u), Offset(right, 34f * u), stroke * 1.2f,
            cap = androidx.compose.ui.graphics.StrokeCap.Round)
        // The path between them, dotted, and the run along it toward the device that joins.
        val y = 22f * u
        val a = phone.right + 7f * u
        val b = screen.left - 7f * u
        var x = a
        while (x < b) { drawCircle(tl.rule, 1.3f * u, Offset(x, y)); x += 6f * u }
        val from = if (incoming) b else a
        val to = if (incoming) a else b
        val head = from + (to - from) * run.value
        drawLine(tl.ink, Offset(from, y), Offset(head, y), stroke, cap = androidx.compose.ui.graphics.StrokeCap.Round)
        // The arrowhead, at the run's tip.
        val dir = if (to > from) 1f else -1f
        val tip = Offset(head, y)
        val path = androidx.compose.ui.graphics.Path().apply {
            moveTo(tip.x - dir * 6f * u, y - 5f * u); lineTo(tip.x, y); lineTo(tip.x - dir * 6f * u, y + 5f * u)
        }
        drawPath(path, tl.ink.copy(alpha = run.value), style = androidx.compose.ui.graphics.drawscope.Stroke(stroke,
            cap = androidx.compose.ui.graphics.StrokeCap.Round, join = androidx.compose.ui.graphics.StrokeJoin.Round))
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
        TextButton(onClick = {
            val manager = context.getSystemService(android.content.Context.CLIPBOARD_SERVICE) as? android.content.ClipboardManager
            manager?.setPrimaryClip(android.content.ClipData.newPlainText("tunlion", command))
            copied = true; tick(view, strong = true)
        }, modifier = Modifier.heightIn(min = 48.dp).semantics { contentDescription = "Copy $command" }) {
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
internal fun InviteScreen(core: TunlionCore, kind: CoreInviteKind, onDone: () -> Unit) {
    val tl = LocalTl.current
    val view = LocalView.current
    var attempt by remember { mutableIntStateOf(0) }
    var invite by remember { mutableStateOf<CoreInvite?>(null) }
    var failure by remember { mutableStateOf<String?>(null) }
    var joined by remember { mutableStateOf<CoreDevice?>(null) }
    var expired by remember { mutableStateOf(false) }
    var length by remember { mutableStateOf(LENGTHS[0]) }
    LaunchedEffect(attempt, length) {
        invite = null; failure = null; joined = null; expired = false
        when (val r = core.invite(kind, length.second)) {
            is CoreInviteResult.Made -> {
                invite = r.invite
                when (val w = core.waitInvite()) {
                    is CoreInviteEnd.Joined -> { joined = w.device; tick(view, strong = true) }
                    CoreInviteEnd.Expired -> expired = true
                }
            }
            is CoreInviteResult.Failed -> failure = r.failure.message
        }
    }
    Text(when (kind) {
        CoreInviteKind.OWN_DEVICE -> ConnectStrings.OWN_TITLE
        CoreInviteKind.PERSON -> ConnectStrings.PERSON_TITLE
        CoreInviteKind.JOIN_KEY -> ConnectStrings.KEY_TITLE
    }, style = TlType.display, color = tl.ink, modifier = Modifier.semantics { heading() })
    if (kind != CoreInviteKind.OWN_DEVICE) {
        Text(if (kind == CoreInviteKind.PERSON) ConnectStrings.PERSON_CAN else ConnectStrings.KEY_CAN, style = TlType.body, color = tl.sub)
        // The lengths the desktop offers (length.rs), the first preselected; never "no end".
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            SectionLabel(ConnectStrings.LENGTH, Modifier.padding(start = 4.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                LENGTHS.forEach { option ->
                    FilterChip(length == option, { length = option }, label = { Text(option.first) },
                        colors = FilterChipDefaults.filterChipColors(selectedContainerColor = tl.ink, selectedLabelColor = tl.inv))
                }
            }
        }
    }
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
                else -> invite?.let { CodeCard(it, kind) } ?: Row(verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    StatusDot(online = null, pulsing = true, size = 8.dp)
                    Text("Making a code…", style = TlType.small, color = tl.sub)
                }
            }
        }
    }
    if (joined == null) TextButton(onClick = onDone, modifier = Modifier.fillMaxWidth()) { Text(ConnectStrings.CANCEL, color = tl.sub) }
}

private val LENGTHS = listOf("1 hour" to 3_600L, "Today" to 0L, "7 days" to 604_800L, "30 days" to 2_592_000L)

@Composable
private fun CodeCard(invite: CoreInvite, kind: CoreInviteKind) {
    val tl = LocalTl.current
    var now by remember { mutableLongStateOf(System.currentTimeMillis() / 1000) }
    LaunchedEffect(invite) { while (true) { now = System.currentTimeMillis() / 1000; delay(1000) } }
    val left = (invite.expiresAt - now).coerceAtLeast(0)
    Column(Modifier.fillMaxWidth().soft().padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Text(invite.code, style = TlType.mono.copy(fontSize = 30.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 1.5.sp),
            color = tl.ink, textAlign = TextAlign.Center, modifier = Modifier.semantics { contentDescription = "Code ${invite.code.toList().joinToString(" ")}" })
        Text(ConnectStrings.endsIn((left / 60).toInt(), (left % 60).toInt()), style = TlType.small, color = tl.sub)
        QrCode(invite.qr, Modifier.size(196.dp).clip(Radii.control).background(Color.White).padding(10.dp))
        Text(ConnectStrings.runThere(), style = TlType.small, color = tl.sub, textAlign = TextAlign.Center)
        Text(ConnectStrings.COMMAND, style = TlType.mono.copy(fontSize = 16.sp), color = tl.ink,
            modifier = Modifier.background(tl.soft, Radii.control).padding(horizontal = 12.dp, vertical = 6.dp))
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
