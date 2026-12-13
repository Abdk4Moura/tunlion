package com.tunlion.android

import androidx.compose.animation.core.*
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.Icon
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/**
 * The hero's signature: tunlion's mark, alive. The arch is the tunnel; the
 * accent block is this phone inside it. Off, the block rests low and grey.
 * Turning on, the block rises into the arch on a spring and takes the accent,
 * and the arch draws itself closed. Starting or stopping, the block breathes.
 */
@Composable
internal fun LiveMark(on: Boolean, busy: Boolean, modifier: Modifier = Modifier) {
    val tl = LocalTl.current
    val reduce = LocalReducedMotion.current
    val rise by animateFloatAsState(if (on) 1f else 0f, if (reduce) snap() else spring(dampingRatio = 0.55f, stiffness = 220f), label = "rise")
    val draw by animateFloatAsState(if (on) 1f else 0.62f, if (reduce) snap() else tween(520, easing = FastOutSlowInEasing), label = "arch")
    // Reduced motion: the block and arch take their place at once and never breathe.
    val still = LocalReducedMotion.current
    val breathe = if (busy && !still) {
        rememberInfiniteTransition(label = "breathe").animateFloat(0.45f, 1f,
            infiniteRepeatable(tween(700, easing = FastOutSlowInEasing), RepeatMode.Reverse), label = "b").value
    } else 1f
    // The moment it connects: one ring leaves the block and fades, once.
    val ring = remember { Animatable(1f) }
    var wasOn by remember { mutableStateOf(on) }
    LaunchedEffect(on) {
        if (on && !wasOn && !reduce) { ring.snapTo(0f); ring.animateTo(1f, tween(900, easing = LinearOutSlowInEasing)) }
        wasOn = on
    }
    val accent = tl.acc
    val block = androidx.compose.ui.graphics.lerp(tl.sub, tl.acc, rise)
    val arch = androidx.compose.ui.graphics.lerp(tl.rule, tl.ink, rise.coerceIn(0f, 1f))
    Canvas(modifier) {
        val u = size.minDimension / 80f
        val stroke = 10f * u
        // The arch as one path, drawn up to `draw` of its length, so it closes as it connects.
        val path = Path().apply {
            moveTo(12f * u, 74f * u); lineTo(12f * u, 24f * u); quadraticTo(12f * u, 10f * u, 26f * u, 10f * u)
            lineTo(54f * u, 10f * u); quadraticTo(68f * u, 10f * u, 68f * u, 24f * u); lineTo(68f * u, 74f * u)
        }
        val measure = androidx.compose.ui.graphics.PathMeasure().apply { setPath(path, false) }
        val partial = Path()
        measure.getSegment(0f, measure.length * draw, partial, true)
        drawPath(partial, arch, style = Stroke(width = stroke, cap = StrokeCap.Butt))
        // The block: 14 x 28 when in, rising from the floor.
        val h = 28f * u * (0.45f + 0.55f * rise)
        drawRect(block.copy(alpha = breathe), Offset(33f * u, 74f * u - h), Size(14f * u, h))
        if (ring.value < 1f) drawCircle(accent.copy(alpha = (1f - ring.value) * 0.6f), radius = (10f + 40f * ring.value) * u,
            center = Offset(40f * u, 60f * u), style = Stroke(width = 3f * u))
    }
}

/** What kind of device a name suggests, for its icon only. Never a fact the UI relies on. */
internal fun deviceIcon(device: CoreDevice): ImageVector {
    val n = device.name.lowercase()
    return when {
        listOf("phone", "pixel", "iphone", "galaxy", "android").any { it in n } -> Icons.Outlined.PhoneAndroid
        listOf("pad", "tab").any { it in n } -> Icons.Outlined.TabletAndroid
        listOf("nas", "storage", "backup", "synology").any { it in n } -> Icons.Outlined.Storage
        listOf("runner", "ci-", "build", "server", "vps", "srv", "box", "node").any { it in n } -> Icons.Outlined.Dns
        listOf("desktop", "pc", "tower", "workstation", "imac").any { it in n } -> Icons.Outlined.DesktopWindows
        listOf("laptop", "book", "mbp", "thinkpad", "xps").any { it in n } -> Icons.Outlined.LaptopMac
        else -> Icons.Outlined.Devices
    }
}

/**
 * A device's face: its kind as an icon on a soft tile, with the state dot as
 * a small badge at the corner (the dot alone carries online or offline).
 */
@Composable
internal fun DeviceGlyph(device: CoreDevice, size: Dp = 40.dp) {
    val tl = LocalTl.current
    Box(Modifier.size(size)) {
        Box(Modifier.fillMaxSize().background(tl.soft, Radii.control), contentAlignment = Alignment.Center) {
            Icon(deviceIcon(device), null, tint = if (device.link is LinkState.Online) tl.ink else tl.sub,
                modifier = Modifier.size(size * 0.52f))
        }
        Box(Modifier.align(Alignment.BottomEnd).offset(3.dp, 3.dp).background(tl.bg, Radii.badge).padding(2.dp)) {
            // The marker follows the link state the core reported, dot and pulse alike.
            when (val link = device.link) {
                is LinkState.Online -> StatusDot(online = true, size = 9.dp)
                is LinkState.Offline -> StatusDot(online = false, size = 9.dp)
                LinkState.Connecting, LinkState.Reconnecting -> StatusDot(online = null, pulsing = true, size = 9.dp)
                LinkState.NotReachedYet -> StatusDot(online = null, size = 9.dp)
            }
        }
    }
}
