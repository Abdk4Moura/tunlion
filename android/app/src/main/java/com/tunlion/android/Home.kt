package com.tunlion.android

import androidx.compose.animation.*
import androidx.compose.animation.core.*
import androidx.compose.foundation.clickable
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

/**
 * Home's hero: this phone, its state in one word, how many of your devices
 * are online, and the switch. What you need in the first second.
 */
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
    Column(Modifier.fillMaxWidth().panel().animateContentSize(spring(stiffness = Spring.StiffnessMediumLow))
        .padding(Sp.s20), verticalArrangement = Arrangement.spacedBy(Sp.s12)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(status.deviceName ?: android.os.Build.MODEL, style = TlType.title, color = tl.ink)
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Sp.s8)) {
                    StatusDot(online = on, pulsing = phase == EnginePhase.STARTING || phase == EnginePhase.STOPPING)
                    AnimatedContent(word, transitionSpec = {
                        (fadeIn(tween(180)) + slideInVertically { it / 2 }) togetherWith (fadeOut(tween(120)) + slideOutVertically { -it / 2 })
                    }, label = "state") { text ->
                        Text(text, style = TlType.body, color = if (on) tl.ok else tl.sub,
                            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                    }
                    if (total > 0) Text("·  $online of $total online", style = TlType.body, color = tl.sub)
                }
            }
            Switch(on, { next -> tick(view, strong = next); onChange(next) }, enabled = !busy,
                colors = SwitchDefaults.colors(
                    checkedTrackColor = tl.ok, checkedThumbColor = tl.inv,
                    uncheckedTrackColor = tl.soft, uncheckedThumbColor = tl.sub, uncheckedBorderColor = tl.rule),
                modifier = Modifier.semantics { contentDescription = "Make this phone available" })
        }
        AnimatedContent(on, transitionSpec = { fadeIn(tween(220)) togetherWith fadeOut(tween(120)) }, label = "hint") { running ->
            Text(if (running) "Your devices can send files to this phone. It never serves a shell or folders."
                else "Turn on so your devices can reach this phone. Turn it off before using a one-time code.",
                style = TlType.small, color = tl.sub)
        }
    }
}

/** One device as a row of the devices panel: dot, name, what it is, and its live state at the right. */
@Composable
internal fun DeviceCard(device: CoreDevice, onClick: () -> Unit) {
    val tl = LocalTl.current
    val press = remember { MutableInteractionSource() }
    val pressed by press.collectIsPressedAsState()
    Row(Modifier.fillMaxWidth().sharedDevice(device.id).pressScale(pressed)
        .clickable(interactionSource = press, indication = androidx.compose.material3.ripple(), onClick = onClick)
        .padding(horizontal = Sp.s16, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Sp.s12)) {
        StatusDot(online = device.online)
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(device.name, style = TlType.heading, color = if (device.online == false) tl.sub else tl.ink,
                modifier = Modifier.sharedText("name-${device.id}"))
            Text(relationshipLabel(device.relationship) + if (device.revoked) " · revoked locally" else "",
                style = TlType.small, color = tl.sub)
            if (device.actions.isNotEmpty()) Text(actionSummary(device.actions), style = TlType.small, color = tl.sub)
        }
        Column(horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(when (device.online) { true -> "Online"; false -> "Offline"; null -> "Availability unknown" },
                style = TlType.small, color = if (device.online == true) tl.ok else tl.sub)
            if (device.online == true && device.route != null) {
                val relayed = device.route == "relayed"
                Text(when (device.route) { "relayed" -> "via relay"; "lan" -> "local"; else -> device.route },
                    style = TlType.small, color = if (relayed) tl.warn else tl.sub)
            }
        }
    }
}

/** The devices panel: one raised surface, hairline rules between rows (the popover's list). */
@Composable
internal fun DevicesPanel(devices: List<CoreDevice>, onOpen: (CoreDevice) -> Unit) {
    val tl = LocalTl.current
    Column(Modifier.fillMaxWidth().panel().animateContentSize(spring(stiffness = Spring.StiffnessMediumLow))) {
        devices.forEachIndexed { index, device ->
            key(device.id) {
                if (index > 0) HorizontalDivider(Modifier.padding(start = 37.dp), color = tl.rule)
                DeviceCard(device) { onOpen(device) }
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
