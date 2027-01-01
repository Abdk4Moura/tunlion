package com.tunlion.android

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.*
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.error
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.password
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import kotlinx.coroutines.delay

/**
 * tunlion's design system on Android, the round-1 tokens as the single
 * source: warm paper and ink with one orange accent (colours light and
 * dark), Instrument Sans and IBM Plex Mono, the 4-point spacing scale,
 * nested radii and the quiet motion durations. Every screen draws only
 * from here and from the app's own components below (PrimaryButton,
 * SecondaryButton, TlSwitch, TlField, TlSheet, TlConfirmDialog): no stock
 * Material input, widget or button is used anywhere in the app, which
 * OwnComponentsTest enforces. Material icons are allowed.
 */
@Immutable
data class TlColors(
    val bg: Color, val surf: Color, val ink: Color, val sub: Color, val rule: Color,
    val soft: Color, val acc: Color, val ok: Color, val bad: Color, val warn: Color, val inv: Color,
    /** Accent and warning as small text: darker in light so they pass WCAG AA (4.5:1) on paper and white. */
    val accText: Color, val warnText: Color,
    /** State fills behind a state word, always paired with the word itself. */
    val okBg: Color, val badBg: Color, val warnBg: Color,
)

internal val LightTl = TlColors(
    bg = Color(0xFFF7F6F2), surf = Color.White, ink = Color(0xFF1D1C1A), sub = Color(0xFF5D5A53),
    rule = Color(0xFFDEDAD0), soft = Color(0xFFEFEDE6), acc = Color(0xFFD55C13), ok = Color(0xFF137738),
    bad = Color(0xFFAF3B43), warn = Color(0xFF9A6B00), inv = Color.White,
    accText = Color(0xFFB24C0F), warnText = Color(0xFF8A6000),
    okBg = Color(0xFFD6F0DA), badBg = Color(0xFFFFE3E1), warnBg = Color(0xFFFEF5DC),
)
internal val DarkTl = TlColors(
    bg = Color(0xFF141412), surf = Color(0xFF1D1C1A), ink = Color(0xFFF2EFE6), sub = Color(0xFFA29E94),
    rule = Color(0xFF33312D), soft = Color(0xFF26251F), acc = Color(0xFFE36927), ok = Color(0xFF73C385),
    bad = Color(0xFFF58A8B), warn = Color(0xFFFFC857), inv = Color(0xFF141412),
    accText = Color(0xFFE36927), warnText = Color(0xFFFFC857),
    okBg = Color(0xFF1A3520), badBg = Color(0xFF472021), warnBg = Color(0xFF332914),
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

/** The 4-point spacing scale. */
internal object Sp {
    val s4 = 4.dp; val s8 = 8.dp; val s12 = 12.dp; val s16 = 16.dp
    val s20 = 20.dp; val s24 = 24.dp; val s32 = 32.dp; val s48 = 48.dp
}

/** Radii nest: the inner radius is the outer minus its inset (badge 3, control 8, card 12, panel 16). */
internal object Radii {
    val badge = RoundedCornerShape(3.dp)
    val sm = RoundedCornerShape(4.dp)
    val control = RoundedCornerShape(8.dp)
    val card = RoundedCornerShape(12.dp)
    val panel = RoundedCornerShape(16.dp)
}

/** The two quiet durations: a state change is 100 ms, a surface entering is 200 ms. */
internal object TlMotion {
    const val STATE_CHANGE_MS = 100
    const val SURFACE_ENTER_MS = 200
}

/** Instrument Sans, bundled: the UI face on every surface. */
internal val TlSans = FontFamily(
    Font(R.font.instrument_sans_regular, FontWeight.Normal),
    Font(R.font.instrument_sans_medium, FontWeight.Medium),
    Font(R.font.instrument_sans_semibold, FontWeight.SemiBold),
    Font(R.font.instrument_sans_bold, FontWeight.Bold),
)

/** IBM Plex Mono, bundled: spoken codes, commands and masked keys. */
internal val TlMono = FontFamily(
    Font(R.font.ibm_plex_mono_regular, FontWeight.Normal),
    Font(R.font.ibm_plex_mono_medium, FontWeight.Medium),
    Font(R.font.ibm_plex_mono_semibold, FontWeight.SemiBold),
)

/** Six sizes (Android one step up for touch), plus the code size read across a room. */
internal object TlType {
    val display = TextStyle(fontFamily = TlSans, fontSize = 28.sp, lineHeight = 34.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.6).sp)
    val title = TextStyle(fontFamily = TlSans, fontSize = 20.sp, lineHeight = 26.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.3).sp)
    val heading = TextStyle(fontFamily = TlSans, fontSize = 16.sp, lineHeight = 22.sp, fontWeight = FontWeight.SemiBold)
    val body = TextStyle(fontFamily = TlSans, fontSize = 15.sp, lineHeight = 22.sp)
    val small = TextStyle(fontFamily = TlSans, fontSize = 13.sp, lineHeight = 18.sp)
    val label = TextStyle(fontFamily = TlSans, fontSize = 11.5.sp, lineHeight = 16.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.9.sp)
    val code = TextStyle(fontFamily = TlMono, fontSize = 32.sp, lineHeight = 40.sp, fontWeight = FontWeight.Medium)
    val mono = TextStyle(fontFamily = TlMono, fontSize = 13.sp, lineHeight = 18.sp)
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

/** True only once a busy action has run a beat, so a quick action never flashes its spinner. */
@Composable
internal fun delayedBusy(busy: Boolean): Boolean {
    var show by remember { mutableStateOf(false) }
    LaunchedEffect(busy) {
        show = false
        if (busy) { delay(300); show = true }
    }
    return busy && show
}

/** A short arc turning: the app's own busy mark (still with animations off). */
@Composable
internal fun TlSpinner(color: Color, modifier: Modifier = Modifier) {
    val turn = if (LocalReducedMotion.current) 0f else rememberInfiniteTransition(label = "spin").animateFloat(0f, 360f,
        infiniteRepeatable(tween(900, easing = LinearEasing)), label = "turn").value
    androidx.compose.foundation.Canvas(modifier) {
        drawArc(color, turn, 270f, false, style = androidx.compose.ui.graphics.drawscope.Stroke(2.dp.toPx(),
            cap = androidx.compose.ui.graphics.StrokeCap.Round))
    }
}

/** The app's own primary button: ink on paper, the control radius, a soft press. At most one per view. */
@Composable
internal fun PrimaryButton(text: String, busy: Boolean = false, enabled: Boolean = true, spoken: String? = null,
    modifier: Modifier = Modifier.fillMaxWidth(), onClick: () -> Unit) {
    val tl = LocalTl.current
    val showProgress = delayedBusy(busy)
    val live = enabled && !busy
    val press = remember { MutableInteractionSource() }
    val pressed by press.collectIsPressedAsState()
    Row(modifier.heightIn(min = 52.dp).pressScale(pressed && live).clip(Radii.control)
        .background(if (live || showProgress) tl.ink else tl.soft, Radii.control)
        .clickable(press, androidx.compose.foundation.LocalIndication.current, enabled = live,
            role = Role.Button, onClick = onClick)
        .then(if (spoken != null) Modifier.semantics { contentDescription = spoken } else Modifier)
        .padding(horizontal = 18.dp),
        horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically) {
        if (showProgress) {
            TlSpinner(tl.inv, Modifier.size(16.dp))
            Spacer(Modifier.width(9.dp))
        }
        Text(if (showProgress) "Please wait…" else text, style = TlType.body.copy(fontWeight = FontWeight.SemiBold),
            color = if (live || showProgress) tl.inv else tl.sub)
    }
}

@Composable
internal fun SecondaryButton(text: String, enabled: Boolean = true, spoken: String? = null, destructive: Boolean = false,
    quiet: Boolean = false, icon: ImageVector? = null, modifier: Modifier = Modifier.fillMaxWidth(), onClick: () -> Unit) {
    val tl = LocalTl.current
    val press = remember { MutableInteractionSource() }
    val pressed by press.collectIsPressedAsState()
    Row(modifier.heightIn(min = 50.dp).pressScale(pressed && enabled).clip(Radii.control)
        .background(tl.surf, Radii.control)
        .border(1.dp, if (destructive && !quiet) tl.bad.copy(alpha = 0.6f) else tl.rule, Radii.control)
        .clickable(press, androidx.compose.foundation.LocalIndication.current, enabled = enabled,
            role = Role.Button, onClick = onClick)
        .then(if (spoken != null) Modifier.semantics { contentDescription = spoken } else Modifier)
        .padding(horizontal = 18.dp),
        horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically) {
        if (icon != null) {
            Icon(icon, null, tint = if (!enabled) tl.sub else if (destructive) tl.bad else tl.ink,
                modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
        }
        val color = when {
            !enabled -> tl.sub
            destructive -> tl.bad
            else -> tl.ink
        }
        Text(text, style = TlType.body.copy(fontWeight = FontWeight.SemiBold), color = color)
    }
}

/** A quiet text action: ink, semibold, a 48 dp target, no button chrome. */
@Composable
internal fun QuietLink(text: String, modifier: Modifier = Modifier, onClick: () -> Unit) {
    val tl = LocalTl.current
    Box(modifier.heightIn(min = 48.dp).clip(Radii.control).clickable(role = Role.Button, onClick = onClick),
        contentAlignment = Alignment.Center) {
        Text(text, style = TlType.body.copy(fontWeight = FontWeight.SemiBold), color = tl.ink,
            modifier = Modifier.padding(horizontal = 12.dp))
    }
}

/** The top bar's button: a 44 dp square with a soft press, the icon in ink. */
@Composable
internal fun BarButton(icon: ImageVector, description: String, enabled: Boolean = true, onClick: () -> Unit) {
    val tl = LocalTl.current
    Box(Modifier.size(44.dp).clip(Radii.control).clickable(enabled = enabled, role = Role.Button, onClick = onClick)
        .semantics { contentDescription = description }, contentAlignment = Alignment.Center) {
        Icon(icon, null, Modifier.size(22.dp), tint = if (enabled) tl.ink else tl.sub)
    }
}

/**
 * The app's own switch: an ink track when on, a soft track with a rule line
 * when off, the thumb travelling on a spring. A 48 dp touch height.
 */
@Composable
internal fun TlSwitch(checked: Boolean, onCheckedChange: (Boolean) -> Unit, enabled: Boolean = true,
    spoken: String? = null, modifier: Modifier = Modifier) {
    val tl = LocalTl.current
    val slide by animateFloatAsState(if (checked) 1f else 0f,
        spring(dampingRatio = 0.7f, stiffness = Spring.StiffnessMediumLow), label = "switch")
    Box(modifier.heightIn(min = 48.dp)
        .then(if (spoken != null) Modifier.semantics { contentDescription = spoken } else Modifier)
        .toggleable(value = checked, enabled = enabled, role = Role.Switch) { onCheckedChange(!checked) }
        .padding(horizontal = 4.dp), contentAlignment = Alignment.CenterStart) {
        Box(Modifier.width(52.dp).height(32.dp)
            .clip(androidx.compose.foundation.shape.CircleShape)
            .background(if (checked) tl.ink else tl.soft, androidx.compose.foundation.shape.CircleShape)
            .border(1.dp, if (checked) tl.ink else tl.rule, androidx.compose.foundation.shape.CircleShape)) {
            Box(Modifier.offset(x = (2 + 22 * slide).dp, y = 3.dp).size(24.dp)
                .clip(androidx.compose.foundation.shape.CircleShape)
                .background(if (checked) tl.inv else tl.sub, androidx.compose.foundation.shape.CircleShape))
        }
    }
}

/**
 * A field in the app's language: its label above, a surface with one hairline
 * that turns ink when focused and red with an error line when wrong.
 */
@Composable
internal fun TlField(value: String, onValue: (String) -> Unit, label: String, enabled: Boolean = true, error: String? = null,
    mono: Boolean = false, keyboard: KeyboardOptions = KeyboardOptions.Default, minLines: Int = 1, maxLines: Int = 1,
    visualTransformation: VisualTransformation = VisualTransformation.None, password: Boolean = false,
    placeholder: String? = null, modifier: Modifier = Modifier,
    trailing: (@Composable () -> Unit)? = null) {
    val tl = LocalTl.current
    val interaction = remember { MutableInteractionSource() }
    val focused by interaction.collectIsFocusedAsState()
    val line = when { error != null -> tl.bad; focused -> tl.ink; else -> tl.rule }
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(label, style = TlType.small, color = tl.sub, modifier = Modifier.padding(start = 4.dp))
        BasicTextField(value, onValue, enabled = enabled, singleLine = maxLines == 1, minLines = minLines, maxLines = maxLines,
            interactionSource = interaction, visualTransformation = visualTransformation,
            textStyle = (if (mono) TlType.mono.copy(fontSize = 17.sp) else TlType.body.copy(fontSize = 16.sp)).copy(color = tl.ink),
            cursorBrush = SolidColor(tl.ink), keyboardOptions = keyboard,
            modifier = modifier.fillMaxWidth().semantics {
                contentDescription = label
                if (password) password()
                if (error != null) this.error(error)
            },
            decorationBox = { inner ->
                Row(Modifier.fillMaxWidth().heightIn(min = 52.dp).background(tl.surf, Radii.control)
                    .border(if (focused || error != null) 1.5.dp else 1.dp, line, Radii.control)
                    .padding(horizontal = 14.dp), verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.weight(1f), contentAlignment = Alignment.CenterStart) {
                        inner()
                        if (value.isEmpty() && placeholder != null)
                            Text(placeholder, style = TlType.body.copy(fontSize = 16.sp), color = tl.sub)
                    }
                    trailing?.invoke()
                }
            })
        if (error != null) Text(error, style = TlType.small, color = tl.bad, modifier = Modifier.padding(start = 4.dp)
            .semantics { liveRegion = LiveRegionMode.Polite })
    }
}

/**
 * The app's own bottom sheet: a scrim, a surface panel rising from the foot
 * with one drag handle, Back dismissing. It lives in its own dialog window,
 * so it covers the screen wherever it is called from (inside a scrolling
 * page included). Taps inside never fall through.
 */
@Composable
internal fun TlSheet(onDismiss: () -> Unit, tall: Boolean = false, content: @Composable ColumnScope.() -> Unit) {
    val tl = LocalTl.current
    val rise = remember { Animatable(1f) }
    val reduced = LocalReducedMotion.current
    LaunchedEffect(Unit) {
        if (!reduced) { rise.snapTo(0f); rise.animateTo(1f, spring(dampingRatio = 0.85f, stiffness = 320f)) }
    }
    // Edge to edge, like the activity (MainActivity): the window covers the
    // system bars, so the scrim does too and the panel reaches the foot of
    // the screen; the panel pads its own content by the navigation bar.
    Dialog(onDismissRequest = onDismiss,
        properties = androidx.compose.ui.window.DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false)) {
        BoxWithConstraints(Modifier.fillMaxSize().background(tl.ink.copy(alpha = 0.45f * rise.value))
            .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null, onClickLabel = "Close", role = Role.Button, onClick = onDismiss),
            contentAlignment = Alignment.BottomCenter) {
            Column((if (tall) Modifier.fillMaxWidth().fillMaxHeight(0.92f) else Modifier.fillMaxWidth().heightIn(max = maxHeight * 0.92f))
                .graphicsLayer { translationY = (1f - rise.value) * 240f }
                .clip(RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp)).background(tl.surf, RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp))
                .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null, role = Role.Button) { }
                // The navigation bar, or the keyboard when it is up (a sheet's field stays in view).
                .windowInsetsPadding(WindowInsets.navigationBars.union(WindowInsets.ime)),
                verticalArrangement = Arrangement.spacedBy(0.dp)) {
                Box(Modifier.align(Alignment.CenterHorizontally).padding(top = 10.dp, bottom = 4.dp)
                    .size(width = 36.dp, height = 4.dp).background(tl.rule, RoundedCornerShape(2.dp)))
                content()
            }
        }
    }
}

/**
 * The app's own confirmation: a panel with the title, one body line and the
 * two answers in the app's own buttons. A destructive confirm is outlined
 * in the bad colour, never the filled primary.
 */
@Composable
internal fun TlConfirmDialog(title: String, body: String? = null, confirmLabel: String, dismissLabel: String = "Cancel",
    destructive: Boolean = false, busy: Boolean = false, onConfirm: () -> Unit, onDismiss: () -> Unit) {
    val tl = LocalTl.current
    Dialog(onDismissRequest = { if (!busy) onDismiss() }) {
        Column(Modifier.fillMaxWidth().panel().padding(20.dp), verticalArrangement = Arrangement.spacedBy(Sp.s12)) {
            Text(title, style = TlType.heading, color = tl.ink, modifier = Modifier.semantics { heading() })
            if (body != null) Text(body, style = TlType.body, color = tl.sub)
            Row(horizontalArrangement = Arrangement.spacedBy(Sp.s12)) {
                SecondaryButton(dismissLabel, enabled = !busy, modifier = Modifier.weight(1f)) { onDismiss() }
                if (destructive) SecondaryButton(confirmLabel, enabled = !busy, destructive = true, modifier = Modifier.weight(1f)) { onConfirm() }
                else PrimaryButton(confirmLabel, busy, modifier = Modifier.weight(1f)) { onConfirm() }
            }
        }
    }
}
