package com.tunlion.android

import androidx.compose.animation.core.*
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay

/** Every string of the first run: the welcome, setting up, and the joined state. */
internal object OnboardingStrings {
    const val WELCOME_TITLE = "Your devices,\nwith no account."
    const val WELCOME_SUB = "Set this phone up as your first device, or join with a code or an invitation."
    const val JOIN = "I have a code or an invitation"
    const val JOIN_SUB = "Join this phone to someone's devices."
    const val SETUP = "Set up this phone as my first device"
    const val SETUP_SUB = "Your identity is made here and stays here."
    const val FOOT = "No account. Nothing uploaded to a cloud drive."
    const val SETUP_TITLE = "Make this phone yours."
    const val SETUP_LEAD = "Your identity lives on this phone. No account or sign-in."
    const val STEP1 = "Keep your recovery words"
    const val STEP1_SUB = "Confirm them before the identity is saved."
    const val STEP2 = "Your identity stays here"
    const val STEP2_SUB = "Stored privately on this phone, not on a server."
    const val CREATE = "Create identity"
    const val HAVE_CODE = "I already have a code"
    const val JOINED = "This phone joined"
    const val JOINED_OWN = "It's one of your devices now. Your other devices see it on their lists."
    const val JOINED_TEMP = "It's a temporary device: it gets only what was shared, and leaves when that ends."
    const val JOINED_ANY = "It's on your Home now, with the devices it can reach."
    const val DONE = "Done"
    const val DISMISS = "Dismiss message"
}

/**
 * The first screen: the live mark settling in, the promise in two lines, and
 * the two ways forward with the same weight, as the desktop's intent rows.
 */
@Composable
internal fun WelcomeScreen(onJoin: () -> Unit, onSetup: () -> Unit) {
    val tl = LocalTl.current
    var shown by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { delay(120); shown = true }
    Column(Modifier.fillMaxWidth().padding(top = 8.dp), verticalArrangement = Arrangement.spacedBy(20.dp)) {
        Column(Modifier.fillMaxWidth().padding(horizontal = 4.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            // The signature: the block rises into the arch once, the "connected" moment, then rests.
            LiveMark(on = shown, busy = false, modifier = Modifier.size(52.dp))
            Text(OnboardingStrings.WELCOME_TITLE, style = TlType.display.copy(fontSize = 32.sp(), lineHeight = 38.sp()),
                color = tl.ink, modifier = Modifier.semantics { heading() })
            Text(OnboardingStrings.WELCOME_SUB, style = TlType.body, color = tl.sub)
        }
        Column(Modifier.fillMaxWidth().panel()) {
            IntentRow(Icons.Outlined.Password, OnboardingStrings.JOIN, OnboardingStrings.JOIN_SUB, onClick = onJoin)
            Hairline()
            IntentRow(Icons.Outlined.PhoneAndroid, OnboardingStrings.SETUP, OnboardingStrings.SETUP_SUB, onClick = onSetup)
        }
        Row(Modifier.padding(horizontal = 4.dp), horizontalArrangement = Arrangement.spacedBy(10.dp),
            verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Outlined.Lock, null, Modifier.size(16.dp), tint = tl.sub)
            Text(OnboardingStrings.FOOT, style = TlType.small, color = tl.sub)
        }
    }
}

/** Setting up: what happens, as two numbered steps in one panel, then the one primary action. */
@Composable
internal fun SetupIntro(busy: Boolean, onCreate: () -> Unit, onHaveCode: () -> Unit) {
    val tl = LocalTl.current
    Column(verticalArrangement = Arrangement.spacedBy(Sp.s8)) {
        Text(OnboardingStrings.SETUP_TITLE, style = TlType.display, color = tl.ink, modifier = Modifier.semantics { heading() })
        Text(OnboardingStrings.SETUP_LEAD, style = TlType.body, color = tl.sub)
    }
    Column(Modifier.fillMaxWidth().panel()) {
        StepRow("01", OnboardingStrings.STEP1, OnboardingStrings.STEP1_SUB)
        Hairline()
        StepRow("02", OnboardingStrings.STEP2, OnboardingStrings.STEP2_SUB)
    }
    PrimaryButton(OnboardingStrings.CREATE, busy = busy, onClick = onCreate)
    QuietLink(OnboardingStrings.HAVE_CODE, Modifier.fillMaxWidth(), onHaveCode)
}

@Composable
private fun StepRow(number: String, title: String, sub: String) {
    val tl = LocalTl.current
    Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 14.dp), horizontalArrangement = Arrangement.spacedBy(14.dp)) {
        Box(Modifier.size(32.dp).background(tl.soft, Radii.control), contentAlignment = Alignment.Center) {
            Text(number, style = TlType.mono.copy(fontWeight = FontWeight.SemiBold), color = tl.accText)
        }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = TlType.body.copy(fontWeight = FontWeight.SemiBold), color = tl.ink)
            Text(sub, style = TlType.small, color = tl.sub)
        }
    }
}

/**
 * Joined: the mark's block rises into the arch (the same moment as switching
 * on), the line says what this phone is now, and Done goes Home.
 */
@Composable
internal fun JoinedState(joinAs: JoinAs?, onDone: () -> Unit) {
    val tl = LocalTl.current
    val view = LocalView.current
    var on by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { delay(160); on = true; tick(view, strong = true) }
    val land by animateFloatAsState(if (on) 1f else 0f, spring(dampingRatio = 0.6f, stiffness = Spring.StiffnessLow), label = "joined")
    Column(Modifier.fillMaxWidth().panel().padding(horizontal = 24.dp, vertical = 28.dp),
        horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(12.dp)) {
        LiveMark(on = on, busy = false, modifier = Modifier.size(64.dp).graphicsLayer { alpha = 0.4f + 0.6f * land })
        Text(OnboardingStrings.JOINED, style = TlType.title, color = tl.ink,
            modifier = Modifier.semantics { heading(); liveRegion = LiveRegionMode.Polite })
        Text(when (joinAs) {
            JoinAs.OWN_DEVICE -> OnboardingStrings.JOINED_OWN
            JoinAs.TEMPORARY -> OnboardingStrings.JOINED_TEMP
            null -> OnboardingStrings.JOINED_ANY
        }, style = TlType.body, color = tl.sub, textAlign = androidx.compose.ui.text.style.TextAlign.Center)
    }
    PrimaryButton(OnboardingStrings.DONE, onClick = onDone)
}

/** A quiet text action: ink, semibold, a 48 dp target, no Material button chrome. */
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

/** A message band under the bar: a small state mark, the line, and a close button. */
@Composable
internal fun NoticeBand(text: String, onDismiss: () -> Unit) {
    val tl = LocalTl.current
    Row(Modifier.fillMaxWidth().background(tl.soft).padding(start = 16.dp, end = 6.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Box(Modifier.size(8.dp).background(tl.warn, androidx.compose.foundation.shape.RoundedCornerShape(2.5.dp)))
        Text(text, style = TlType.small, color = tl.ink,
            modifier = Modifier.weight(1f).padding(vertical = 12.dp).semantics { liveRegion = LiveRegionMode.Polite })
        BarButton(Icons.Outlined.Close, OnboardingStrings.DISMISS, onClick = onDismiss)
    }
}

private fun Int.sp() = androidx.compose.ui.unit.TextUnit(this.toFloat(), androidx.compose.ui.unit.TextUnitType.Sp)

/** The secondary action: a hairline outline, ink text, the primary button's height. */
@Composable
internal fun SecondaryButton(text: String, enabled: Boolean = true, onClick: () -> Unit) {
    val tl = LocalTl.current
    Box(Modifier.fillMaxWidth().heightIn(min = 50.dp).clip(Radii.control).border(1.dp, tl.rule, Radii.control)
        .clickable(enabled = enabled, role = Role.Button, onClick = onClick), contentAlignment = Alignment.Center) {
        Text(text, style = TlType.body.copy(fontWeight = FontWeight.SemiBold), color = if (enabled) tl.ink else tl.sub)
    }
}

/**
 * A field in the app's language: its label above, a surface with one hairline
 * that turns ink when focused and red with an error line when wrong.
 */
@Composable
internal fun TlField(value: String, onValue: (String) -> Unit, label: String, enabled: Boolean = true, error: String? = null,
    mono: Boolean = false, keyboard: androidx.compose.foundation.text.KeyboardOptions = androidx.compose.foundation.text.KeyboardOptions.Default) {
    val tl = LocalTl.current
    val interaction = remember { androidx.compose.foundation.interaction.MutableInteractionSource() }
    val focused by interaction.collectIsFocusedAsState()
    val line = when { error != null -> tl.bad; focused -> tl.ink; else -> tl.rule }
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(label, style = TlType.small, color = tl.sub, modifier = Modifier.padding(start = 4.dp))
        androidx.compose.foundation.text.BasicTextField(value, onValue, enabled = enabled, singleLine = true, interactionSource = interaction,
            textStyle = (if (mono) TlType.mono.copy(fontSize = 17.sp()) else TlType.body.copy(fontSize = 16.sp())).copy(color = tl.ink),
            cursorBrush = androidx.compose.ui.graphics.SolidColor(tl.ink), keyboardOptions = keyboard,
            modifier = Modifier.fillMaxWidth().semantics { contentDescription = label; if (error != null) this.error(error) },
            decorationBox = { inner ->
                Box(Modifier.fillMaxWidth().heightIn(min = 52.dp).background(tl.surf, Radii.control)
                    .border(if (focused || error != null) 1.5.dp else 1.dp, line, Radii.control)
                    .padding(horizontal = 14.dp), contentAlignment = Alignment.CenterStart) { inner() }
            })
        if (error != null) Text(error, style = TlType.small, color = tl.bad, modifier = Modifier.padding(start = 4.dp)
            .semantics { liveRegion = LiveRegionMode.Polite })
    }
}

/** The recovery words as a two-column grid of numbered cells, read down then across like the printed sheet. */
@Composable
internal fun WordGrid(phrase: String) {
    val tl = LocalTl.current
    val words = phrase.trim().split(Regex("\\s+"))
    val half = (words.size + 1) / 2
    Row(Modifier.fillMaxWidth().panel().padding(12.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        for (column in 0 until 2) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                for (i in column * half until minOf(words.size, (column + 1) * half)) {
                    Row(Modifier.fillMaxWidth().heightIn(min = 42.dp).background(tl.soft, Radii.control).padding(horizontal = 10.dp),
                        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text("${i + 1}".padStart(2, ' '), style = TlType.mono.copy(fontSize = 12.sp()), color = tl.sub)
                        Text(words[i], style = TlType.mono.copy(fontSize = 16.sp(), fontWeight = FontWeight.SemiBold), color = tl.ink)
                    }
                }
            }
        }
    }
}
