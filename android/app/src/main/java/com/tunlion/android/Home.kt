package com.tunlion.android

import androidx.compose.animation.*
import androidx.compose.animation.core.*
import androidx.compose.foundation.clickable
import androidx.compose.foundation.border
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.unit.sp
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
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

/** The same bounds on Home and on the device page: the row grows into the page header. */
@OptIn(ExperimentalSharedTransitionApi::class)
@Composable
internal fun Modifier.sharedDevice(key: String): Modifier {
    val shared = LocalShared.current ?: return this
    val scope = LocalNavScope.current ?: return this
    return with(shared) {
        this@sharedDevice.sharedBounds(rememberSharedContentState("device-$key"), animatedVisibilityScope = scope,
            boundsTransform = DeviceBounds,
            resizeMode = SharedTransitionScope.ResizeMode.RemeasureToBounds)
    }
}

@OptIn(ExperimentalSharedTransitionApi::class)
@Composable
internal fun Modifier.sharedText(key: String): Modifier {
    val shared = LocalShared.current ?: return this
    val scope = LocalNavScope.current ?: return this
    return with(shared) {
        this@sharedText.sharedBounds(rememberSharedContentState("text-$key"), animatedVisibilityScope = scope,
            boundsTransform = DeviceBounds)
    }
}

/** Home's hero, compact: this phone, its state, how many devices are online, the switch. */
@Composable
internal fun StatusHero(status: CoreStatus, phase: EnginePhase, busy: Boolean, onChange: (Boolean) -> Unit) {
    val tl = LocalTl.current
    val view = LocalView.current
    val on = status.engineRunning
    val online = status.devices.count { it.online == true }
    val total = status.devices.size
    val word = when (phase) {
        EnginePhase.STARTING -> "Starting…"
        EnginePhase.STOPPING -> "Stopping…"
        EnginePhase.FAILED -> "Needs attention"
        else -> if (on) "Available" else "Off"
    }
    Row(Modifier.fillMaxWidth().panel().padding(horizontal = Sp.s20, vertical = Sp.s16),
        verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(status.deviceName ?: android.os.Build.MODEL, style = TlType.heading.copy(fontSize = 18.sp), color = tl.ink)
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Sp.s8)) {
                StatusDot(online = on, pulsing = phase == EnginePhase.STARTING || phase == EnginePhase.STOPPING, size = 8.dp)
                AnimatedContent(word, transitionSpec = {
                    (fadeIn(tween(180)) + slideInVertically { it / 2 }) togetherWith (fadeOut(tween(120)) + slideOutVertically { -it / 2 })
                }, label = "state") { text ->
                    Text(text, style = TlType.small, color = tl.sub, modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                }
                if (total > 0) Text("·  $online of $total online", style = TlType.small, color = tl.sub)
            }
        }
        Switch(on, { next -> tick(view, strong = next); onChange(next) }, enabled = !busy,
            colors = SwitchDefaults.colors(
                checkedTrackColor = tl.ink, checkedThumbColor = tl.inv,
                uncheckedTrackColor = tl.soft, uncheckedThumbColor = tl.sub, uncheckedBorderColor = tl.rule),
            modifier = Modifier.semantics { contentDescription = "Make this phone available" })
    }
}

/**
 * One device, one line: the dot carries online or offline, the name is the
 * row. A quiet second line only when something is off (cut off, an end, can't
 * send yet); a small `relay` tag only when the route is notable.
 */
@Composable
internal fun DeviceCard(device: CoreDevice, onClick: () -> Unit) {
    val tl = LocalTl.current
    val press = remember { MutableInteractionSource() }
    val pressed by press.collectIsPressedAsState()
    Row(Modifier.fillMaxWidth().sharedDevice(device.id).pressScale(pressed)
        .clickable(interactionSource = press, indication = androidx.compose.material3.ripple(), onClick = onClick)
        .heightIn(min = 52.dp).padding(horizontal = Sp.s16, vertical = 12.dp)
        .semantics(mergeDescendants = true) { contentDescription = deviceSpoken(device) },
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Sp.s12)) {
        StatusDot(online = device.online, size = 8.dp)
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(device.name, style = TlType.body.copy(fontWeight = FontWeight.Medium),
                color = if (device.online == true) tl.ink else tl.sub, modifier = Modifier.sharedText("name-${device.id}"))
            deviceNote(device)?.let { Text(it, style = TlType.small, color = tl.sub) }
        }
        if (device.online == true && device.route == "relayed") {
            Text("relay", style = TlType.label.copy(letterSpacing = 0.3.sp), color = tl.warnText,
                modifier = Modifier.border(1.dp, tl.warn.copy(alpha = 0.5f), Radii.badge).padding(horizontal = 5.dp, vertical = 1.dp))
        }
    }
}

/** The one quiet line under a name, or none: only what is off. */
internal fun deviceNote(device: CoreDevice): String? {
    val send = device.actions.firstOrNull { it.kind == CoreActionKind.SEND }?.state
    return when {
        device.revoked -> "cut off"
        device.expiry != null -> device.expiry
        send == CoreAccessState.BLOCKED || send == CoreAccessState.PENDING -> "can't send yet"
        else -> null
    }
}

/** A row read aloud: name, state, and the note (G4: a label that makes sense alone). */
internal fun deviceSpoken(device: CoreDevice): String = listOfNotNull(device.name,
    when (device.online) { true -> if (device.route == "relayed") "online, through a relay" else "online"; false -> "offline"; null -> "state unknown" },
    deviceNote(device)).joinToString(", ")

/** A group of rows in one raised panel, hairline rules between them (the popover's list). */
@Composable
internal fun DeviceGroup(label: String, devices: List<CoreDevice>, onOpen: (CoreDevice) -> Unit) {
    val tl = LocalTl.current
    Column(verticalArrangement = Arrangement.spacedBy(Sp.s8)) {
        SectionLabel(label, Modifier.padding(start = 4.dp))
        Column(Modifier.fillMaxWidth().panel().animateContentSize(spring(stiffness = Spring.StiffnessMediumLow))) {
            devices.forEachIndexed { index, device ->
                key(device.id) {
                    if (index > 0) HorizontalDivider(Modifier.padding(start = 36.dp), color = tl.rule)
                    DeviceCard(device) { onOpen(device) }
                }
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
    val quiet = devices.filter { it.relationship == CoreRelationship.TEMPORARY || it.online == false }
    val shown = devices - quiet.toSet()
    val yours = shown.filter { it.relationship == CoreRelationship.FLEET || it.relationship == CoreRelationship.UNKNOWN }
    val shared = shown.filter { it.relationship == CoreRelationship.PAIRED }
    var open by rememberSaveable { mutableStateOf(false) }
    Column(verticalArrangement = Arrangement.spacedBy(Sp.s20)) {
        if (yours.isNotEmpty()) DeviceGroup("Yours", yours, onOpen)
        if (shared.isNotEmpty()) DeviceGroup("Shared with you", shared, onOpen)
        if (quiet.isNotEmpty()) {
            val temporary = quiet.count { it.relationship == CoreRelationship.TEMPORARY }
            val offline = quiet.size - temporary
            val line = listOfNotNull(
                if (temporary > 0) "+$temporary temporary" else null,
                if (offline > 0) "$offline offline" else null).joinToString(" · ")
            Column(Modifier.fillMaxWidth().animateContentSize(spring(stiffness = Spring.StiffnessMediumLow))) {
                Row(Modifier.fillMaxWidth().clip(Radii.control).clickable { open = !open }
                    .padding(horizontal = 4.dp, vertical = 10.dp).semantics { stateDescription = if (open) "shown" else "hidden" },
                    verticalAlignment = Alignment.CenterVertically) {
                    Text(line, style = TlType.small, color = tl.sub, modifier = Modifier.weight(1f))
                    val turn by animateFloatAsState(if (open) 180f else 0f, spring(stiffness = Spring.StiffnessMediumLow), label = "chev")
                    Icon(Icons.Outlined.ExpandMore, if (open) "Hide" else "Show", tint = tl.sub,
                        modifier = Modifier.size(20.dp).graphicsLayer { rotationZ = turn })
                }
                if (open) Column(Modifier.fillMaxWidth().panel()) {
                    quiet.forEachIndexed { index, device ->
                        key(device.id) {
                            if (index > 0) HorizontalDivider(Modifier.padding(start = 36.dp), color = tl.rule)
                            DeviceCard(device) { onOpen(device) }
                        }
                    }
                }
            }
        }
    }
}

/** One entry of the Actions sheet. */
internal data class HomeAction(val label: String, val icon: ImageVector, val run: () -> Unit)

/**
 * The main menu on the phone: the CLI's first-screen entries, in its order and
 * words, only those this phone can do. One scrolling list.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun ActionsSheet(actions: List<HomeAction>, onDismiss: () -> Unit) {
    val tl = LocalTl.current
    val state = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = state, containerColor = tl.surf,
        shape = androidx.compose.foundation.shape.RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp),
        dragHandle = { BottomSheetDefaults.DragHandle(color = tl.rule) }) {
        Column(Modifier.fillMaxWidth().navigationBarsPadding().padding(bottom = Sp.s16)) {
            SectionLabel("Actions", Modifier.padding(horizontal = Sp.s24, vertical = Sp.s8))
            actions.forEach { action ->
                Row(Modifier.fillMaxWidth().clickable { action.run() }.padding(horizontal = Sp.s24, vertical = Sp.s16),
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Sp.s16)) {
                    Icon(action.icon, null, tint = tl.sub, modifier = Modifier.size(22.dp))
                    Text(action.label, style = TlType.body.copy(fontWeight = FontWeight.Medium), color = tl.ink)
                }
            }
        }
    }
}

/** The empty devices state: one sentence and one quiet line (G6). */
@Composable
internal fun NoDevices() {
    val tl = LocalTl.current
    Column(Modifier.fillMaxWidth().panel().padding(Sp.s20), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text("No other devices yet.", style = TlType.heading, color = tl.ink)
        Text("Connect one, or use Files to send and receive with a one-time code.", style = TlType.small, color = tl.sub)
    }
}

internal val SendIcon: ImageVector get() = Icons.Outlined.Send

/** The device page's header: the Home row grown into a panel, the name as the page title. */
@Composable
internal fun DeviceHeader(device: CoreDevice) {
    val tl = LocalTl.current
    Column(Modifier.fillMaxWidth().sharedDevice(device.id).panel().padding(Sp.s20),
        verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Sp.s12)) {
            StatusDot(online = device.online, size = 11.dp)
            Text(device.name, style = TlType.display, color = tl.ink,
                modifier = Modifier.sharedText("name-${device.id}").semantics { heading() })
        }
        if (device.online == true && device.route != null) {
            Text(when (device.route) { "relayed" -> "online · via relay"; "lan" -> "online · local"; else -> "online · ${device.route}" },
                style = TlType.body, color = tl.sub)
        }
    }
}
