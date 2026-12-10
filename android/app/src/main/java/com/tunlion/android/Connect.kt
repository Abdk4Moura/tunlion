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
    const val OWN = "Add one of my devices"
    const val OWN_SUB = "A laptop, a server or another phone of yours."
    const val PERSON = "Share with someone"
    const val PERSON_SUB = "They get only what you choose, until a time you pick."
    const val KEY = "Make a join key"
    const val KEY_SUB = "For a runner or a server that joins on its own."
    const val HAVE = "I have a code or an invitation"
    const val HAVE_SUB = "Join this phone to someone's devices."
    const val OWN_TITLE = "Add one of your devices"
    const val PERSON_TITLE = "Share with someone"
    const val KEY_TITLE = "Make a join key"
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

/** The person's intent first: the three ways in the main menu's own words, then the join for this phone. */
@Composable
internal fun ConnectChooser(canInvite: Boolean, onPick: (CoreInviteKind) -> Unit, onHaveCode: () -> Unit) {
    val tl = LocalTl.current
    Text(ConnectStrings.TITLE, style = TlType.display, color = tl.ink, modifier = Modifier.semantics { heading() })
    if (canInvite) {
        Column(Modifier.fillMaxWidth().soft()) {
            ChoiceRow(Icons.Outlined.Devices, ConnectStrings.OWN, ConnectStrings.OWN_SUB) { onPick(CoreInviteKind.OWN_DEVICE) }
            Hairline()
            ChoiceRow(Icons.Outlined.PersonAdd, ConnectStrings.PERSON, ConnectStrings.PERSON_SUB) { onPick(CoreInviteKind.PERSON) }
            Hairline()
            ChoiceRow(Icons.Outlined.Key, ConnectStrings.KEY, ConnectStrings.KEY_SUB) { onPick(CoreInviteKind.JOIN_KEY) }
        }
    }
    Column(Modifier.fillMaxWidth().soft()) {
        ChoiceRow(Icons.Outlined.QrCodeScanner, ConnectStrings.HAVE, ConnectStrings.HAVE_SUB, onHaveCode)
    }
}

@Composable
private fun ChoiceRow(icon: ImageVector, title: String, sub: String, onClick: () -> Unit) {
    val tl = LocalTl.current
    Row(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = 16.dp, vertical = 16.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
        Box(Modifier.size(40.dp).background(tl.soft, Radii.control), contentAlignment = Alignment.Center) {
            Icon(icon, null, tint = tl.ink, modifier = Modifier.size(22.dp))
        }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = TlType.body.copy(fontWeight = FontWeight.Medium), color = tl.ink)
            Text(sub, style = TlType.small, color = tl.sub)
        }
        Icon(Icons.Outlined.ChevronRight, null, tint = tl.sub)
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
