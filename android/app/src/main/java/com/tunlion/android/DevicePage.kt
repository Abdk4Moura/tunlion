package com.tunlion.android

import androidx.compose.animation.*
import androidx.compose.animation.core.*
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay

/** A row whose value can be copied: tap anywhere on it; the icon turns into a tick for a moment. */
@Composable
internal fun CopyRow(label: String, value: String, copyValue: String = value, mono: Boolean = true) {
    val tl = LocalTl.current
    val clipboard = LocalClipboardManager.current
    val view = LocalView.current
    var copied by remember { mutableStateOf(false) }
    LaunchedEffect(copied) { if (copied) { delay(1400); copied = false } }
    Row(Modifier.fillMaxWidth().clickable(onClickLabel = "Copy $label") {
            clipboard.setText(AnnotatedString(copyValue)); tick(view); copied = true
        }.heightIn(min = 52.dp).padding(horizontal = Sp.s16, vertical = 10.dp)
        .semantics(mergeDescendants = true) { contentDescription = "$label, $value" },
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Sp.s12)) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Text(value, style = if (mono) TlType.mono.copy(fontSize = 15.sp) else TlType.body, color = tl.ink)
            Text(label, style = TlType.small, color = tl.sub)
        }
        AnimatedContent(copied, transitionSpec = { (fadeIn() + scaleIn(initialScale = 0.6f)) togetherWith fadeOut() }, label = "copy") { done ->
            Icon(if (done) Icons.Outlined.Check else Icons.Outlined.ContentCopy, null,
                tint = if (done) tl.ok else tl.sub, modifier = Modifier.size(20.dp))
        }
    }
}

/** One look's route in the page's words; a route the engine did not name is never called direct. */
internal fun linkWord(p: CoreProbe.Link): String = when {
    p.relayed -> "via relay"
    p.route == "lan" -> "local network"
    p.route == "direct" -> "direct"
    else -> "connected"
}

/** Route, latency, last seen and system: the answers to "how is it doing", in one calm panel. */
@Composable
internal fun GlancePanel(device: CoreDevice, facts: CoreDeviceFacts?, lastProbe: CoreProbe.Link?) {
    val route = when {
        device.link !is LinkState.Online -> null
        lastProbe != null -> linkWord(lastProbe)
        else -> routeWordForStatus((device.link as LinkState.Online).route)
    }
    // Last seen is history the core recorded, shown whenever the device is not
    // online now: a fact, never a presence claim of its own.
    val lastSeen = if (device.link !is LinkState.Online)
        facts?.lastSeen?.let { whenWords(it) }
            ?: (device.link as? LinkState.Offline)?.seenText?.takeIf { it.isNotBlank() }
        else null
    val rows = listOfNotNull(
        route?.let { "Route" to it },
        lastProbe?.rttMs?.let { "Latency" to "$it ms" },
        lastSeen?.let { "Last seen" to it },
        facts?.os?.let { "System" to it },
    )
    if (rows.isNotEmpty()) Column(Modifier.fillMaxWidth().soft()) {
        rows.forEachIndexed { i, (label, value) ->
            if (i > 0) Hairline()
            SettingRow(label, value)
        }
    }
}

/** The address a named service opens at: its name, no port (the device's front door implies it). */
internal fun serviceUrl(name: String): String = "http://$name/"

/**
 * The device's named services, as the core lists them: the name, the core's
 * words for where it is and who may use it, and Open in the browser for one
 * this phone may use. Nothing here decides; the rows are the core's.
 */
@Composable
internal fun ServicesPanel(services: List<CoreService>, onOpen: (String) -> Unit) {
    val tl = LocalTl.current
    if (services.isEmpty()) return
    Column(Modifier.fillMaxWidth().soft()) {
        Text("Services", style = TlType.small.copy(fontWeight = FontWeight.Medium), color = tl.sub,
            modifier = Modifier.padding(start = Sp.s16, top = Sp.s12, end = Sp.s16).semantics { heading() })
        services.forEachIndexed { i, s ->
            if (i > 0) Hairline()
            Row(Modifier.fillMaxWidth().heightIn(min = 52.dp).padding(horizontal = Sp.s16, vertical = 8.dp)
                .semantics(mergeDescendants = true) { contentDescription = "${s.name}, ${s.said}" },
                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Sp.s12)) {
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                    Text(s.name, style = TlType.mono.copy(fontSize = 15.sp), color = tl.ink)
                    Text(s.said, style = TlType.small, color = tl.sub)
                }
                if (s.usable) TextButton(onClick = { onOpen(serviceUrl(s.name)) },
                    modifier = Modifier.semantics { contentDescription = "Open ${s.name} in the browser" }) { Text("Open") }
            }
        }
    }
}

/** Addresses and keys, copyable; folded under one row so the page stays calm. */
@Composable
internal fun AddressesPanel(facts: CoreDeviceFacts) {
    val tl = LocalTl.current
    var open by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxWidth().soft().animateContentSize(spring(stiffness = Spring.StiffnessMediumLow))) {
        Row(Modifier.fillMaxWidth().clickable(onClickLabel = if (open) "Hide" else "Show", role = androidx.compose.ui.semantics.Role.Button) { open = !open }
            .padding(horizontal = 16.dp, vertical = 14.dp)
            .semantics { stateDescription = if (open) "shown" else "hidden" },
            verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Addresses and keys", style = TlType.body.copy(fontWeight = FontWeight.Medium), color = tl.ink)
                if (!open) Text(listOfNotNull(facts.meshIpv4, facts.meshName).joinToString(" · "), style = TlType.small, color = tl.sub)
            }
            val turn by animateFloatAsState(if (open) 180f else 0f, spring(stiffness = Spring.StiffnessMediumLow), label = "addr")
            Icon(Icons.Outlined.ExpandMore, null, tint = tl.sub, modifier = Modifier.graphicsLayer { rotationZ = turn })
        }
        if (open) {
            facts.meshName?.let { Hairline(); CopyRow("Name on your mesh", it) }
            facts.meshIpv4?.let { Hairline(); CopyRow("IPv4", it) }
            facts.meshIpv6?.let { Hairline(); CopyRow("IPv6", it) }
            facts.deviceKeyShort?.let { Hairline(); CopyRow("Device key", it, facts.deviceKeyFull ?: it) }
        }
    }
}


/**
 * Check connection: tunlion's `reach --until-direct`, live. Looks stream in as
 * rows; above them the path between this phone and the device. While the link
 * turns through a relay, the path bows up through a relay node; the moment it
 * goes direct, the node lets go and the path pulls straight on a spring, and a
 * light runs along it once.
 */
@Composable
internal fun ReachSheet(core: TunlionCore, device: CoreDevice, onLink: (CoreProbe.Link) -> Unit, onDismiss: () -> Unit) {
    val tl = LocalTl.current
    val view = LocalView.current
    val looks = remember { mutableStateListOf<CoreProbe>() }
    var done by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(device.name) {
        val started = System.currentTimeMillis()
        while (true) {
            val p = core.probe(device.name)
            looks.add(p)
            if (p is CoreProbe.Link) onLink(p)
            when {
                p is CoreProbe.Link && !p.relayed -> {
                    tick(view, strong = true)
                    // "Direct" only when the engine named a direct or local route.
                    done = (if (p.route == "direct" || p.route == "lan") "Direct now" else "Connected") + (p.rttMs?.let { ", $it ms." } ?: ".")
                    break
                }
                p is CoreProbe.Unavailable -> { done = "Checking isn't available in this build."; break }
                System.currentTimeMillis() - started > 30_000 -> {
                    done = if (p is CoreProbe.Link) "Still on a relay after 30 seconds. Everything stays end-to-end encrypted."
                        else "No link to ${device.name} right now. It may be asleep or offline."
                    break
                }
            }
            delay(650)
        }
    }
    val last = looks.lastOrNull() as? CoreProbe.Link
    val reduce = LocalReducedMotion.current
    val straight by animateFloatAsState(if (last != null && !last.relayed) 1f else 0f,
        if (reduce) snap() else spring(dampingRatio = 0.45f, stiffness = 160f), label = "straight")
    val run = remember { Animatable(0f) }
    LaunchedEffect(straight >= 0.99f) { if (straight >= 0.99f && !reduce) run.animateTo(1f, tween(700, easing = FastOutSlowInEasing)) }
    TlSheet(onDismiss, tall = true) {
        Column(Modifier.fillMaxWidth().padding(horizontal = 24.dp).padding(bottom = 20.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)) {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(device.name, style = TlType.title, color = tl.ink,
                    modifier = Modifier.semantics { heading() })
                Text(linkText(device.link),
                    style = TlType.small, color = tl.sub)
            }
            // The path: this phone at the left, the device at the right.
            val linkColor = if (last == null) tl.rule else if (last.relayed) tl.warn else tl.ok
            val ink = tl.ink; val sub = tl.sub; val acc = tl.acc; val surf = tl.surf; val warn = tl.warn
            Canvas(Modifier.fillMaxWidth().height(84.dp)) {
                val y = size.height * 0.68f
                val a = Offset(18.dp.toPx(), y); val b = Offset(size.width - 18.dp.toPx(), y)
                val lift = (1f - straight) * size.height * 0.52f
                val mid = Offset(size.width / 2, y - lift)
                val path = Path().apply { moveTo(a.x, a.y); quadraticTo(mid.x, mid.y - lift * 0.6f, b.x, b.y) }
                drawPath(path, linkColor, style = Stroke(width = 3.dp.toPx(), cap = StrokeCap.Round,
                    pathEffect = if (last == null) PathEffect.dashPathEffect(floatArrayOf(10f, 10f)) else null))
                // The relay node, letting go as the path straightens.
                if (straight < 0.95f && last != null) {
                    drawCircle(surf, 9.dp.toPx() * (1f - straight), Offset(mid.x, mid.y - lift * 0.3f))
                    drawCircle(warn.copy(alpha = 1f - straight), 9.dp.toPx() * (1f - straight), Offset(mid.x, mid.y - lift * 0.3f),
                        style = Stroke(2.dp.toPx()))
                }
                // The light that runs along the straight path once.
                if (run.value in 0.01f..0.99f) drawCircle(acc, 5.dp.toPx(), Offset(a.x + (b.x - a.x) * run.value, y))
                drawCircle(ink, 8.dp.toPx(), a); drawCircle(if (device.link is LinkState.Online) ink else sub, 8.dp.toPx(), b)
            }
            Row(Modifier.fillMaxWidth()) {
                Text("This phone", style = TlType.small, color = tl.sub, modifier = Modifier.weight(1f))
                Text(device.name, style = TlType.small, color = tl.sub)
            }
            Column(Modifier.fillMaxWidth().heightIn(max = 220.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                looks.takeLast(6).forEachIndexed { _, p ->
                    key(looks.indexOf(p)) {
                        val appear = remember { Animatable(0f) }
                        LaunchedEffect(Unit) { appear.animateTo(1f, spring(stiffness = Spring.StiffnessMediumLow)) }
                        Row(Modifier.fillMaxWidth().graphicsLayer { alpha = appear.value }, horizontalArrangement = Arrangement.spacedBy(10.dp),
                            verticalAlignment = Alignment.CenterVertically) {
                            val (word, color) = when (p) {
                                is CoreProbe.Link -> linkWord(p) to
                                    (if (p.relayed) tl.warnText else tl.ok)
                                CoreProbe.NoLink -> "no link yet" to tl.sub
                                CoreProbe.Unavailable -> "not available" to tl.sub
                            }
                            Text(word, style = TlType.body, color = color, modifier = Modifier.weight(1f))
                            if (p is CoreProbe.Link && p.rttMs != null) Text("${p.rttMs} ms", style = TlType.mono, color = tl.sub)
                        }
                    }
                }
            }
            AnimatedContent(done, label = "verdict") { text ->
                if (text == null) Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    StatusDot(online = null, pulsing = true, size = 8.dp)
                    Text("Looking for a direct path…", style = TlType.small, color = tl.sub)
                } else Text(text, style = TlType.body.copy(fontWeight = FontWeight.Medium), color = tl.ink,
                    modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
            }
            PrimaryButton(if (done == null) "Stop" else "Done", onClick = onDismiss)
        }
    }
}
