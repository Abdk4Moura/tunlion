package com.tunlion.android

import android.app.Activity
import android.view.WindowManager
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Every string of this phone's owner key (Settings > Owner keys). One place,
 * so a test can compare them with the design spec word for word. The spec's
 * strings (section 21 and 5.3-5.4) are marked; the rest are the recovery
 * words approval, which the spec's request-card path will replace.
 */
internal object OwnerKeyStrings {
    const val GROUP = "Owner keys"                                     // spec 21.1
    const val ROW = "This phone's security chip"                       // spec 21.1
    const val TITLE = "Owner key"
    const val NOT_SET_UP = "Not set up"                                // spec 21.1
    const val READY = "Ready"                                          // spec 21.4
    const val NOT_ON_MESH = "Not available"
    const val OTHER_KEY = "Another owner key"
    const val NOT_COUNTING = "Doesn't count now"
    const val HEADING = "Use this phone to approve owner actions"      // spec 21.1
    const val FACTS = "Your fingerprint unlocks it. It never leaves this phone." // spec 21.1
    const val SET_UP = "Set up with fingerprint"                       // spec 21.1
    const val DONE = "This phone can now approve owner actions."       // spec 21.4
    const val WORDS_HEADING = "Approve with your recovery words"
    const val WORDS_BODY = "Type the 12 words you wrote down when you set up your devices. They approve this phone's owner key once and are not kept on this phone."
    const val WORDS_FIELD = "Recovery words"
    const val SHOW = "Show"
    const val HIDE = "Hide"
    const val ADD = "Add this phone's owner key"
    const val ADD_NOTE = "Then confirm with your fingerprint."
    const val WRONG_WORDS = "These aren't your recovery words. Nothing was added."
    const val CANCELLED = "Fingerprint was cancelled. Nothing was signed."   // spec 5.4 proof_cancelled
    const val NO_MESH = "This phone isn't one of your devices yet. Join it to your devices first, then set up its owner key."
    const val NO_FINGERPRINT = "Add a fingerprint in Android Settings first. It unlocks this phone's owner key."
    const val NO_STRONG_BIOMETRIC = "This phone has no fingerprint sensor tunlion can use, so it can't hold an owner key."
    const val OLD_ANDROID = "This phone needs Android 11 or newer to hold an owner key."
    const val ALREADY = "This phone already holds an owner key. One owner key per device."
    const val NOT_COUNTING_LINE = "This phone's owner key doesn't count now: it was removed, or this phone was cut off."
    fun chipRefused(reason: String) = "This phone's security chip can't hold an owner key: $reason. Nothing was added."
    fun failed(reason: String) = "Couldn't add this phone's owner key: $reason. Nothing was added."
}

private sealed interface Step {
    data object Intro : Step
    class Words(val made: ChipKey.Made) : Step
    data object Done : Step
}

internal fun ownerKeyValue(state: CoreOwnerKeyState) = when (state) {
    CoreOwnerKeyState.READY -> OwnerKeyStrings.READY
    CoreOwnerKeyState.NOT_SET_UP -> OwnerKeyStrings.NOT_SET_UP
    CoreOwnerKeyState.OTHER_KEY_HERE -> OwnerKeyStrings.OTHER_KEY
    CoreOwnerKeyState.NOT_COUNTING -> OwnerKeyStrings.NOT_COUNTING
    CoreOwnerKeyState.NO_MESH, CoreOwnerKeyState.UNAVAILABLE -> OwnerKeyStrings.NOT_ON_MESH
}

/**
 * Settings > Owner keys > This phone's security chip. Make the Keystore key,
 * check its attestation once, take the recovery words that approve the
 * addition, and let the core ask for the one fingerprint that signs.
 */
@Composable
internal fun OwnerKeyScreen(core: TunlionCore, onSensitiveScreen: (Boolean) -> Unit, onChanged: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var state by remember { mutableStateOf<CoreOwnerKeyState?>(null) }
    var step by remember { mutableStateOf<Step>(Step.Intro) }
    var busy by remember { mutableStateOf(false) }
    var line by remember { mutableStateOf<String?>(null) }
    var words by remember { mutableStateOf("") }
    var shown by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { state = core.ownerKey() }

    // The recovery words are as secret as it gets: no screenshots, no
    // feedback capture, and the field is cleared when the screen goes.
    val secret = step is Step.Words
    DisposableEffect(secret) {
        val window = (context as? Activity)?.window
        // Restore what was there: another screen may have set FLAG_SECURE.
        val wasSecure = window?.attributes?.flags?.and(WindowManager.LayoutParams.FLAG_SECURE) != 0
        if (secret) {
            window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            onSensitiveScreen(true)
        }
        onDispose {
            if (secret) {
                if (!wasSecure) window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                onSensitiveScreen(false)
            }
        }
    }
    DisposableEffect(Unit) { onDispose { words = "" } }

    Text(OwnerKeyStrings.HEADING, style = TlType.title, color = LocalTl.current.ink,
        modifier = Modifier.semantics { heading() })
    SecondaryText(OwnerKeyStrings.FACTS)
    line?.let {
        Text(it, style = TlType.body, color = LocalTl.current.warnText,
            modifier = Modifier.testTag("owner-key-line").semantics { liveRegion = LiveRegionMode.Polite })
    }

    when (val s = step) {
        Step.Done -> {
            Text(OwnerKeyStrings.DONE, style = TlType.body, color = LocalTl.current.ink,
                modifier = Modifier.testTag("owner-key-done").semantics { liveRegion = LiveRegionMode.Polite })
        }
        is Step.Words -> {
            Text(OwnerKeyStrings.WORDS_HEADING, style = TlType.heading, color = LocalTl.current.ink,
                modifier = Modifier.semantics { heading() })
            SecondaryText(OwnerKeyStrings.WORDS_BODY)
            NoLearningInput {
            TlField(words, { words = it }, OwnerKeyStrings.WORDS_FIELD, enabled = !busy,
                minLines = 3, maxLines = 4, password = true,
                // Hidden by default, also from accessibility dumps: the field
                // exposes dots, not the words, until the person shows them.
                visualTransformation = if (shown) androidx.compose.ui.text.input.VisualTransformation.None
                    else androidx.compose.ui.text.input.PasswordVisualTransformation(),
                keyboard = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false,
                    keyboardType = KeyboardType.Password),
                // A password for accessibility services too, shown or not:
                // they must not read the words out or log them.
                modifier = Modifier.testTag("owner-key-words"),
                trailing = {
                    Box(Modifier.heightIn(min = 48.dp).clip(Radii.control)
                        .clickable(role = androidx.compose.ui.semantics.Role.Button) { shown = !shown }
                        .padding(horizontal = 10.dp), contentAlignment = Alignment.Center) {
                        Text(if (shown) OwnerKeyStrings.HIDE else OwnerKeyStrings.SHOW,
                            style = TlType.small.copy(fontWeight = androidx.compose.ui.text.font.FontWeight.SemiBold),
                            color = LocalTl.current.ink)
                    }
                })
            }
            PrimaryButton(OwnerKeyStrings.ADD, busy, enabled = words.trim().split(Regex("\\s+")).size == 12) {
                scope.launch {
                    busy = true
                    line = null
                    val result = core.enrolOwnerKey(s.made.compressed, words)
                    busy = false
                    when (result) {
                        CoreResult.Success -> { words = ""; step = Step.Done; state = core.ownerKey(); onChanged() }
                        is CoreResult.Failure -> line = when (result.kind) {
                            CoreErrorKind.INVALID_INPUT -> OwnerKeyStrings.WRONG_WORDS
                            CoreErrorKind.CANCELLED -> OwnerKeyStrings.CANCELLED
                            else -> OwnerKeyStrings.failed(result.message.trimEnd('.'))
                        }
                    }
                }
            }
            SecondaryText(OwnerKeyStrings.ADD_NOTE)
        }
        Step.Intro -> {
            val blocker = when (state) {
                null -> ""
                CoreOwnerKeyState.READY -> null
                CoreOwnerKeyState.NO_MESH, CoreOwnerKeyState.UNAVAILABLE -> OwnerKeyStrings.NO_MESH
                CoreOwnerKeyState.OTHER_KEY_HERE -> OwnerKeyStrings.ALREADY
                CoreOwnerKeyState.NOT_COUNTING -> OwnerKeyStrings.NOT_COUNTING_LINE
                CoreOwnerKeyState.NOT_SET_UP -> if (!ChipKey.supported) OwnerKeyStrings.OLD_ANDROID else when (ChipKey.biometric(context)) {
                    ChipKey.Biometric.READY -> null
                    ChipKey.Biometric.NONE_ENROLLED -> OwnerKeyStrings.NO_FINGERPRINT
                    else -> OwnerKeyStrings.NO_STRONG_BIOMETRIC
                }
            }
            when {
                state == CoreOwnerKeyState.READY -> Text(OwnerKeyStrings.DONE, style = TlType.body, color = LocalTl.current.ink)
                blocker == "" -> Unit
                blocker != null -> Text(blocker, style = TlType.body, color = LocalTl.current.ink,
                    modifier = Modifier.testTag("owner-key-blocker"))
                else -> PrimaryButton(OwnerKeyStrings.SET_UP, busy) {
                    scope.launch {
                        busy = true
                        line = null
                        val made = try {
                            withContext(Dispatchers.IO) { if (android.os.Build.VERSION.SDK_INT >= 30) ChipKey.make() else null }
                        } catch (e: Exception) {
                            line = OwnerKeyStrings.chipRefused(e.javaClass.simpleName); null
                        }
                        busy = false
                        if (made == null) return@launch
                        when (val v = made.verdict) {
                            is KeyAttestation.Verdict.Hardware -> step = Step.Words(made)
                            is KeyAttestation.Verdict.Refused -> { ChipKey.delete(); line = OwnerKeyStrings.chipRefused(v.reason) }
                        }
                    }
                }
            }
        }
    }
    // Asks this phone answered or did not show, kept here for 30 days.
    AskHistory(core)
}

/**
 * The keyboard must not learn the recovery words: every editor inside asks
 * for IME_FLAG_NO_PERSONALIZED_LEARNING (and the field is a password field,
 * which keyboards do not learn from either).
 */
@OptIn(androidx.compose.ui.ExperimentalComposeUiApi::class)
@Composable
private fun NoLearningInput(content: @Composable () -> Unit) {
    androidx.compose.ui.platform.InterceptPlatformTextInput(
        interceptor = { request, next ->
            next.startInputMethod(object : androidx.compose.ui.platform.PlatformTextInputMethodRequest {
                override fun createInputConnection(outAttributes: android.view.inputmethod.EditorInfo): android.view.inputmethod.InputConnection {
                    val connection = request.createInputConnection(outAttributes)
                    outAttributes.imeOptions = outAttributes.imeOptions or android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
                    return connection
                }
            })
        },
        content = content,
    )
}
