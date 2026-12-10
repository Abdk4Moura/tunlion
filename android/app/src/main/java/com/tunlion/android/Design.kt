package com.tunlion.android

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.*
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * tunlion's tokens on Android: desktop/ui-slint/tokens.slint, scaled for a
 * phone. Same colours (light and dark), the same nesting radii, the same
 * one-accent and ink-primary rules. Sizes step up one notch for touch.
 */
@Immutable
data class TlColors(
    val bg: Color, val surf: Color, val ink: Color, val sub: Color, val rule: Color,
    val soft: Color, val acc: Color, val ok: Color, val bad: Color, val warn: Color, val inv: Color,
    /** Accent and warning as small text: darker in light so they pass WCAG AA (4.5:1) on paper and white. */
    val accText: Color, val warnText: Color,
)

internal val LightTl = TlColors(
    bg = Color(0xFFF7F6F2), surf = Color.White, ink = Color(0xFF1D1C1A), sub = Color(0xFF5D5A53),
    rule = Color(0xFFDEDAD0), soft = Color(0xFFEFEDE6), acc = Color(0xFFD55C13), ok = Color(0xFF137738),
    bad = Color(0xFFAF3B43), warn = Color(0xFF9A6B00), inv = Color.White,
    accText = Color(0xFFB24C0F), warnText = Color(0xFF8A6000),
)
internal val DarkTl = TlColors(
    bg = Color(0xFF141412), surf = Color(0xFF1D1C1A), ink = Color(0xFFF2EFE6), sub = Color(0xFFA29E94),
    rule = Color(0xFF33312D), soft = Color(0xFF26251F), acc = Color(0xFFE36927), ok = Color(0xFF73C385),
    bad = Color(0xFFF58A8B), warn = Color(0xFFFFC857), inv = Color(0xFF141412),
    accText = Color(0xFFE36927), warnText = Color(0xFFFFC857),
)

internal val LocalTl = staticCompositionLocalOf { LightTl }

/** True when the person turned animations off (Settings > Accessibility > Remove animations). */
internal val LocalReducedMotion = staticCompositionLocalOf { false }

@Composable
internal fun reducedMotion(): Boolean {
    val context = androidx.compose.ui.platform.LocalContext.current
    return remember {
        android.provider.Settings.Global.getFloat(context.contentResolver, android.provider.Settings.Global.ANIMATOR_DURATION_SCALE, 1f) == 0f
    }
}

/** The 4 dp scale. */
internal object Sp { val s4 = 4.dp; val s8 = 8.dp; val s12 = 12.dp; val s16 = 16.dp; val s20 = 20.dp; val s24 = 24.dp; val s32 = 32.dp }

/** Radii nest: badge 3, control 8, card 12, panel 16 (desktop 2/6/8/10, one step up for touch). */
internal object Radii {
    val badge = RoundedCornerShape(3.dp)
    val control = RoundedCornerShape(8.dp)
    val card = RoundedCornerShape(12.dp)
    val panel = RoundedCornerShape(16.dp)
}

/** Six sizes, as the desktop: display, title, heading, body, small, label. */
internal object TlType {
    val display = TextStyle(fontSize = 28.sp, lineHeight = 34.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.6).sp)
    val title = TextStyle(fontSize = 20.sp, lineHeight = 26.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.3).sp)
    val heading = TextStyle(fontSize = 16.sp, lineHeight = 22.sp, fontWeight = FontWeight.SemiBold)
    val body = TextStyle(fontSize = 15.sp, lineHeight = 21.sp)
    val small = TextStyle(fontSize = 13.sp, lineHeight = 18.sp)
    val label = TextStyle(fontSize = 11.5.sp, lineHeight = 14.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.9.sp)
    val mono = TextStyle(fontSize = 13.sp, fontFamily = FontFamily.Monospace)
}

@Composable
internal fun TlTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    val tl = if (dark) DarkTl else LightTl
    val scheme = if (dark) darkColorScheme(
        primary = tl.acc, onPrimary = tl.inv, background = tl.bg, onBackground = tl.ink,
        surface = tl.surf, onSurface = tl.ink, surfaceVariant = tl.soft, onSurfaceVariant = tl.sub,
        outline = tl.rule, outlineVariant = tl.rule, error = tl.bad, surfaceContainerLow = tl.surf,
        surfaceContainer = tl.surf, surfaceContainerHigh = tl.surf,
    ) else lightColorScheme(
        primary = tl.acc, onPrimary = tl.inv, background = tl.bg, onBackground = tl.ink,
        surface = tl.surf, onSurface = tl.ink, surfaceVariant = tl.soft, onSurfaceVariant = tl.sub,
        outline = tl.rule, outlineVariant = tl.rule, error = tl.bad, surfaceContainerLow = tl.surf,
        surfaceContainer = tl.surf, surfaceContainerHigh = tl.surf,
    )
    CompositionLocalProvider(LocalTl provides tl, LocalReducedMotion provides reducedMotion()) {
        MaterialTheme(colorScheme = scheme, content = content)
    }
}

/** A raised panel: surface fill, one hairline rule, no shadow (the desktop's panel). */
internal fun Modifier.panel(shape: Shape = Radii.panel) = composed {
    val tl = LocalTl.current
    this.clip(shape).background(tl.surf, shape).border(BorderStroke(1.dp, tl.rule), shape)
}

/** A quiet container: a fill and no line, where whitespace alone would be too weak. */
internal fun Modifier.soft(shape: Shape = Radii.panel) = composed {
    this.clip(shape).background(LocalTl.current.surf, shape)
}

/** The section label: small, spaced capitals drawn from a sentence-case string (mock style). */
@Composable
internal fun SectionLabel(text: String, modifier: Modifier = Modifier, trailing: String? = null) {
    val tl = LocalTl.current
    Row(modifier, verticalAlignment = Alignment.CenterVertically) {
        Text(text.uppercase(), style = TlType.label, color = tl.sub)
        if (trailing != null) {
            Text("  ·  $trailing", style = TlType.label, color = tl.accText)
        }
    }
}

/**
 * The state marker: a small rounded square, filled in the state's colour when
 * live, outlined when not. Starting states breathe (the desktop's one pulse).
 */
@Composable
internal fun StatusDot(online: Boolean?, pulsing: Boolean = false, size: androidx.compose.ui.unit.Dp = 9.dp) {
    val tl = LocalTl.current
    val shape = RoundedCornerShape(2.5.dp)
    val alpha = if (pulsing && !LocalReducedMotion.current) {
        val t = rememberInfiniteTransition(label = "pulse")
        t.animateFloat(0.35f, 1f, infiniteRepeatable(tween(900, easing = FastOutSlowInEasing), RepeatMode.Reverse), label = "a").value
    } else 1f
    val color by animateColorAsState(if (online == true) tl.ok else tl.sub, spring(stiffness = Spring.StiffnessLow), label = "dot")
    Box(Modifier.size(size).alpha(alpha).then(
        if (online == true || pulsing) Modifier.background(color, shape)
        else Modifier.border(1.5.dp, color, shape)))
}

/** The accent time badge (the mock's `18:00` box): something ends at this time. */
@Composable
internal fun TimeBadge(text: String) {
    val tl = LocalTl.current
    Text(text, style = TlType.small.copy(fontWeight = FontWeight.SemiBold), color = tl.accText,
        modifier = Modifier.border(1.dp, tl.acc, Radii.badge).padding(horizontal = 5.dp, vertical = 1.dp))
}

/** A press that sinks a little and springs back: the feel of every tappable surface. */
internal fun Modifier.pressScale(pressed: Boolean) = composed {
    val s by animateFloatAsState(if (pressed) 0.975f else 1f, spring(dampingRatio = 0.6f, stiffness = Spring.StiffnessMediumLow), label = "press")
    this.scale(s)
}

/** A short, physical confirmation for key actions (a toggle, an answer). */
internal fun tick(view: android.view.View, strong: Boolean = false) {
    val kind = if (strong && android.os.Build.VERSION.SDK_INT >= 30) android.view.HapticFeedbackConstants.CONFIRM
        else android.view.HapticFeedbackConstants.CLOCK_TICK
    view.performHapticFeedback(kind)
}

/**
 * A settings row, the set menu's shape: the label at the left, the value
 * (or a control) at the right, the whole row tappable when it opens something.
 */
@Composable
internal fun SettingRow(label: String, value: String? = null, detail: String? = null, onClick: (() -> Unit)? = null,
    trailing: (@Composable () -> Unit)? = null) {
    val tl = LocalTl.current
    Row(Modifier.fillMaxWidth().then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier)
        .heightIn(min = 52.dp).padding(horizontal = Sp.s16, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Sp.s12)) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(label, style = TlType.body, color = tl.ink)
            if (detail != null) Text(detail, style = TlType.small, color = tl.sub)
        }
        if (value != null) Text(value, style = TlType.body, color = tl.sub)
        trailing?.invoke()
    }
}

/** A titled group of rows in one panel, hairlines between rows. */
@Composable
internal fun SettingGroup(label: String, content: @Composable ColumnScope.() -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(Sp.s8)) {
        SectionLabel(label, Modifier.padding(start = 4.dp))
        Column(Modifier.fillMaxWidth().panel(), content = content)
    }
}

@Composable
internal fun Hairline() = androidx.compose.material3.HorizontalDivider(Modifier.padding(start = Sp.s16), color = LocalTl.current.rule)
