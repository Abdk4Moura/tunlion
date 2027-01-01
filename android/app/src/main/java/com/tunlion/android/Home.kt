package com.tunlion.android

import androidx.compose.animation.*
import androidx.compose.animation.core.*
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.border
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.unit.sp
import androidx.compose.ui.text.withStyle
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.ui.platform.testTag
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

/** Shared-element scopes for the Home to device transition, provided by TunlionApp. */
@OptIn(ExperimentalSharedTransitionApi::class)
internal val LocalShared = compositionLocalOf<SharedTransitionScope?> { null }
internal val LocalNavScope = compositionLocalOf<AnimatedVisibilityScope?> { null }

@OptIn(ExperimentalSharedTransitionApi::class)
private val DeviceBounds = BoundsTransform { _, _ -> spring(dampingRatio = 0.85f, stiffness = 380f) }

/**
 * The same bounds on Home and on the device page: the row grows into the page
 * header. One shared element per row, scaled to the animating bounds rather
 * than re-measured on every frame.
 */
@OptIn(ExperimentalSharedTransitionApi::class)
@Composable
internal fun Modifier.sharedDevice(key: String): Modifier {
    val shared = LocalShared.current ?: return this
    val scope = LocalNavScope.current ?: return this
    return with(shared) {
        this@sharedDevice.sharedBounds(rememberSharedContentState("device-$key"), animatedVisibilityScope = scope,
            boundsTransform = DeviceBounds,
            resizeMode = SharedTransitionScope.ResizeMode.ScaleToBounds())
    }
}

/**
 * Home's hero: the live mark (the signature), this phone's name, its state and
 * how many of your devices are online, and the switch. No sentence.
 */
@Composable
internal fun StatusHero(status: CoreStatus, phase: EnginePhase, busy: Boolean, onChange: (Boolean) -> Unit) {
    val tl = LocalTl.current
    val view = LocalView.current
    val on = status.engineRunning
    val moving = phase == EnginePhase.STARTING || phase == EnginePhase.STOPPING
    val word = when (phase) {
        EnginePhase.STARTING -> "Connecting…"
        EnginePhase.STOPPING -> "Stopping…"
        EnginePhase.FAILED -> "Needs attention"
        else -> if (on) "Available" else "Off"
    }
    Row(Modifier.fillMaxWidth().soft().padding(horizontal = Sp.s20, vertical = 18.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Sp.s16)) {
        LiveMark(on = on, busy = moving, modifier = Modifier.size(44.dp))
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(status.deviceName ?: "This phone", style = TlType.title, color = tl.ink)
            // One text, so at large font sizes it wraps as a sentence rather than as two columns.
            AnimatedContent(word, transitionSpec = {
                (fadeIn(tween(200, 60)) + slideInVertically(spring(stiffness = Spring.StiffnessMediumLow)) { it / 2 }) togetherWith
                    (fadeOut(tween(120)) + slideOutVertically { -it / 2 })
            }, label = "state") { text ->
                Text(androidx.compose.ui.text.buildAnnotatedString {
                    withStyle(androidx.compose.ui.text.SpanStyle(color = if (on) tl.ok else tl.sub, fontWeight = FontWeight.Medium)) { append(text) }
                    // The core's count; null online means the core cannot tell, which is not offline.
                    status.devicesOnline?.takeIf { status.devicesTotal > 0 }?.let { online ->
                        withStyle(androidx.compose.ui.text.SpanStyle(color = tl.sub)) { append("  ·  $online of ${status.devicesTotal} online") }
                    }
                }, style = TlType.small, modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
            }
        }
        TlSwitch(on, { next -> tick(view, strong = next); onChange(next) }, enabled = !busy,
            spoken = "Make this phone available")
    }
}

/**
 * The exit node choice. The core lists the devices it allows, the ones it
 * refuses with why, and decides the default routes; a chosen device the core
 * stopped allowing carries nothing, and the row says why.
 */
@Composable
internal fun ExitNodeRow(
    current: String?,
    refusal: String?,
    choices: List<CoreExitRow>, picked: String,
    refused: List<CoreExitRefusal>,
    busy: Boolean,
    onChoose: (String) -> Unit,
) {
    val tl = LocalTl.current
    var open by rememberSaveable { mutableStateOf(false) }
    Column(Modifier.fillMaxWidth().soft().padding(horizontal = 16.dp)) {
        SettingRow("Exit node", current ?: "Off",
            detail = if (current != null && refusal != null) "Not in use, $refusal" else "Send internet traffic through a device",
            onClick = if (busy) null else ({ open = true }))
    }
    if (open) TlSheet(onDismiss = { open = false }) {
        Column(Modifier.fillMaxWidth().padding(bottom = Sp.s16)) {
            Row(Modifier.fillMaxWidth().padding(start = Sp.s24, end = Sp.s8, top = Sp.s8),
                verticalAlignment = Alignment.CenterVertically) {
                SectionLabel("Exit node", Modifier.weight(1f))
                BarButton(Icons.Outlined.Close, "Close exit node choices") { open = false }
            }
            Column(Modifier.verticalScroll(rememberScrollState())) {
                choices.forEach { (value, label) ->
                    Row(Modifier.fillMaxWidth().clickable { open = false; onChoose(value) }
                        .padding(horizontal = Sp.s24, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Sp.s16)) {
                        Text(label, style = TlType.body, color = tl.ink, modifier = Modifier.weight(1f))
                        if (value == picked) Icon(Icons.Outlined.Check, "Selected", tint = tl.ok, modifier = Modifier.size(20.dp))
                    }
                }
                // Devices the core will not route through: shown, not choosable, with the core's reason.
                refused.forEach { device ->
                    Row(Modifier.fillMaxWidth().padding(horizontal = Sp.s24, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Sp.s16)) {
                        Column(Modifier.weight(1f)) {
                            Text(device.name, style = TlType.body, color = tl.sub)
                            Text(device.reason, style = TlType.small, color = tl.sub)
                        }
                        if (device.name == picked) Icon(Icons.Outlined.Check, "Selected, not in use", tint = tl.sub, modifier = Modifier.size(20.dp))
                    }
                }
            }
        }
    }
}

/**
 * One device, one line: its kind as an icon with the state dot as a badge,
 * the name, and a quiet second line only when something is off. A small
 * `relay` tag only when the route is notable. No box: whitespace separates.
 */
@Composable
internal fun DeviceCard(device: CoreDevice, index: Int = 0, onClick: () -> Unit) {
    val tl = LocalTl.current
    val press = remember { MutableInteractionSource() }
    val pressed by press.collectIsPressedAsState()
    // Rows arrive one after another, a beat apart, once.
    val still = LocalReducedMotion.current
    val appear = remember { Animatable(if (still) 1f else 0f) }
    LaunchedEffect(Unit) {
        if (still) return@LaunchedEffect
        kotlinx.coroutines.delay(35L * index)
        appear.animateTo(1f, spring(dampingRatio = 0.8f, stiffness = Spring.StiffnessMediumLow))
    }
    Row(Modifier.fillMaxWidth().graphicsLayer { alpha = appear.value; translationY = (1f - appear.value) * 24f }
        .sharedDevice(device.id).pressScale(pressed).clip(Radii.card)
        .clickable(interactionSource = press, indication = androidx.compose.material3.ripple(), onClick = onClick)
        .padding(horizontal = 4.dp, vertical = 8.dp)
        .semantics(mergeDescendants = true) { contentDescription = deviceSpoken(device) },
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
        DeviceGlyph(device)
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Text(device.name, style = TlType.body.copy(fontSize = 16.sp, fontWeight = FontWeight.Medium),
                color = if (device.link is LinkState.Online) tl.ink else tl.sub)
            deviceNote(device)?.let { Text(it, style = TlType.small, color = tl.sub) }
        }
        // The state word at the right, in the core's own words: the route only
        // when the core named one, never a badge the word already says.
        Text(linkText(device.link), style = TlType.small, color = tl.sub, maxLines = 1,
            modifier = Modifier.padding(start = Sp.s8))
        Icon(Icons.Outlined.ChevronRight, null, tint = tl.sub, modifier = Modifier.size(18.dp))
    }
}

/** The one quiet line under a name, or none: only what is off. */
internal fun deviceNote(device: CoreDevice): String? {
    val send = device.actions.firstOrNull { it.kind == CoreActionKind.SEND }?.state
    return when {
        device.revoked -> "frozen"
        device.expiry != null -> device.expiry
        !device.canSendFiles && send != null -> device.actions.first { it.kind == CoreActionKind.SEND }.reason.takeIf { send == CoreAccessState.BLOCKED }
        else -> null
    }
}

/** A row read aloud: name, state, and the note (G4: a label that makes sense alone). */
internal fun deviceSpoken(device: CoreDevice): String = listOfNotNull(device.name,
    when (val link = device.link) {
        is LinkState.Online -> if (routeWordForStatus(link.route) == "relayed") "online, through a relay" else linkSpoken(link)
        else -> linkSpoken(link)
    },
    deviceNote(device)).joinToString(", ")

/** A group of rows under a section label, no box around them. */
@Composable
internal fun DeviceGroup(label: String, devices: List<CoreDevice>, start: Int = 0, onOpen: (CoreDevice) -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        SectionLabel(label, Modifier.padding(start = 4.dp, bottom = 6.dp))
        Column(Modifier.fillMaxWidth().animateContentSize(spring(stiffness = Spring.StiffnessMediumLow))) {
            devices.forEachIndexed { index, device ->
                key(device.id) { DeviceCard(device, start + index, remember(device, onOpen) { { onOpen(device) } }) }
            }
        }
    }
}

/**
 * Home's device list: yours, then shared with you; temporary and offline
 * devices fold into one quiet line that opens in place.
 */
@Composable
internal fun DevicesPanel(devices: List<CoreDevice>, onOpen: (CoreDevice) -> Unit) {
    val tl = LocalTl.current
    // The 2 s poll hands a new list each time; split it only when it changed.
    // A device the owner removed is listed apart (the core's relationship):
    // never under Paired, and never folded in with the offline ones.
    val removed = remember(devices) { devices.filter { it.relationship == CoreRelationship.REMOVED } }
    val listed = remember(devices, removed) { devices - removed.toSet() }
    val quiet = remember(listed) { listed.filter { it.relationship == CoreRelationship.TEMPORARY || it.link is LinkState.Offline } }
    val shown = remember(listed, quiet) { listed - quiet.toSet() }
    val yours = remember(shown) { shown.filter { it.relationship == CoreRelationship.FLEET } }
    LaunchedEffect(devices.size) { if (devices.isNotEmpty()) android.util.Log.i("TunlionEnrol", "HOME_DEVICES count=${devices.size}") }
    val shared = remember(shown) { shown.filter { it.relationship == CoreRelationship.PAIRED || it.relationship == CoreRelationship.UNKNOWN } }
    var open by rememberSaveable { mutableStateOf(false) }
    Column(verticalArrangement = Arrangement.spacedBy(Sp.s20)) {
        if (yours.isNotEmpty()) DeviceGroup("Your devices", yours, 0, onOpen)
        if (shared.isNotEmpty()) DeviceGroup("Paired", shared, yours.size, onOpen)
        if (removed.isNotEmpty()) DeviceGroup("Removed, reach nothing", removed, yours.size + shared.size, onOpen)
        if (quiet.isNotEmpty()) {
            val temporary = quiet.count { it.relationship == CoreRelationship.TEMPORARY }
            val offline = quiet.count { it.link is LinkState.Offline && it.relationship != CoreRelationship.TEMPORARY }
            val line = listOfNotNull(
                if (temporary > 0) "+$temporary temporary" else null,
                if (offline > 0) "$offline offline" else null).joinToString(" · ")
            Column(Modifier.fillMaxWidth().animateContentSize(spring(stiffness = Spring.StiffnessMediumLow))) {
                Row(Modifier.fillMaxWidth().clip(Radii.control)
                    .clickable(onClickLabel = if (open) "Hide" else "Show", role = androidx.compose.ui.semantics.Role.Button) { open = !open }
                    .padding(horizontal = 4.dp, vertical = 10.dp).semantics { stateDescription = if (open) "shown" else "hidden" },
                    verticalAlignment = Alignment.CenterVertically) {
                    Text(line, style = TlType.small, color = tl.sub, modifier = Modifier.weight(1f))
                    val turn by animateFloatAsState(if (open) 180f else 0f, spring(stiffness = Spring.StiffnessMediumLow), label = "chev")
                    Icon(Icons.Outlined.ExpandMore, if (open) "Hide" else "Show", tint = tl.sub,
                        modifier = Modifier.size(20.dp).graphicsLayer { rotationZ = turn })
                }
                if (open) Column(Modifier.fillMaxWidth()) {
                    quiet.forEachIndexed { index, device ->
                        key(device.id) { DeviceCard(device, index, remember(device, onOpen) { { onOpen(device) } }) }
                    }
                }
            }
        }
    }
}

/** One entry of the Actions sheet. */
internal data class HomeAction(val label: String, val icon: ImageVector, val sub: String? = null, val run: () -> Unit)

/**
 * The main menu on the phone: the CLI's first-screen entries, in its order and
 * words, only those this phone can do. One scrolling list on the app's own
 * sheet: an icon, the entry's words and one quiet line saying what it does.
 */
@Composable
internal fun ActionsSheet(actions: List<HomeAction>, onDismiss: () -> Unit) {
    val tl = LocalTl.current
    TlSheet(onDismiss) {
        Column(Modifier.fillMaxWidth().padding(bottom = Sp.s16)) {
            Row(Modifier.fillMaxWidth().padding(start = Sp.s24, end = Sp.s8, top = Sp.s8),
                verticalAlignment = Alignment.CenterVertically) {
                SectionLabel("Actions", Modifier.weight(1f))
                BarButton(Icons.Outlined.Close, "Close actions") { onDismiss() }
            }
            Column(Modifier.verticalScroll(rememberScrollState())) {
                actions.forEach { action ->
                    Row(Modifier.fillMaxWidth().clickable { action.run() }.padding(horizontal = Sp.s24, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Sp.s16)) {
                        Box(Modifier.size(40.dp).background(tl.soft, Radii.control), contentAlignment = Alignment.Center) {
                            Icon(action.icon, null, tint = tl.ink, modifier = Modifier.size(21.dp))
                        }
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(action.label, style = TlType.body.copy(fontWeight = FontWeight.Medium), color = tl.ink)
                            action.sub?.let { Text(it, style = TlType.small, color = tl.sub) }
                        }
                        Icon(Icons.Outlined.ChevronRight, null, tint = tl.sub, modifier = Modifier.size(18.dp))
                    }
                }
            }
        }
    }
}

/** The empty devices state, with a little character: the mark waiting for company. */
@Composable
internal fun NoDevices(onConnect: () -> Unit = {}) {
    val tl = LocalTl.current
    Column(Modifier.fillMaxWidth().padding(vertical = Sp.s24), horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.Bottom) {
            LiveMark(on = true, busy = false, modifier = Modifier.size(40.dp))
            LiveMark(on = false, busy = true, modifier = Modifier.size(40.dp).graphicsLayer { alpha = 0.5f })
        }
        Text("No other devices yet.", style = TlType.heading, color = tl.ink)
        Text("Connect one, or use Files to send and receive with a one-time code.", style = TlType.small, color = tl.sub,
            textAlign = androidx.compose.ui.text.style.TextAlign.Center)
        QuietLink("Connect a device", onClick = onConnect)
    }
}

internal val SendIcon: ImageVector get() = Icons.Outlined.Send

/** What this device is to this phone, in one word, or null when the core does not say. */
internal fun relationshipWord(relationship: CoreRelationship): String? = when (relationship) {
    CoreRelationship.FLEET -> "your device"
    CoreRelationship.PAIRED -> "paired"
    CoreRelationship.TEMPORARY -> "temporary"
    CoreRelationship.UNKNOWN -> null
    CoreRelationship.REMOVED -> "removed"
}

/** The device page's header: the Home row grown into the page title. */
@Composable
internal fun DeviceHeader(device: CoreDevice, onRename: (() -> Unit)? = null) {
    val tl = LocalTl.current
    Row(Modifier.fillMaxWidth().sharedDevice(device.id).padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Sp.s16)) {
        DeviceGlyph(device, size = 56.dp)
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Sp.s8)) {
                Text(device.name, style = TlType.display, color = tl.ink, modifier = Modifier.weight(1f, fill = false).semantics { heading() })
                // Owner phone only: Rename sits with the name; the core draws the screen.
                if (onRename != null) Icon(Icons.Outlined.Edit, "Rename", tint = tl.sub,
                    modifier = Modifier.size(40.dp).clip(Radii.control).clickable(role = Role.Button, onClick = onRename).padding(10.dp).testTag("owner-rename"))
            }
            Text(listOfNotNull(
                linkText(device.link),
                relationshipWord(device.relationship),
                deviceNote(device)).joinToString(" · "), style = TlType.body, color = tl.sub)
        }
    }
}
