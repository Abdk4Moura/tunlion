package com.tunlion.android

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

/** The core's owner actions. The screen, its question and the result lines are the core's words. */
enum class CoreOwnerActionKind { REMOVE, UNFREEZE, RENAME, FREEZE, REVOKE, NEVER, GRANT }

data class CoreOwnerActionRequest(
    val kind: CoreOwnerActionKind,
    val deviceKey: String,
    val newName: String? = null,
    val grant: String? = null,
    val verb: String? = null,
    val granteeKey: String? = null,
    val until: Long? = null,
)

data class CoreOwnerActionItem(val id: String, val text: String, val keepable: Boolean, val keep: Boolean, val whyNot: String?)

data class CoreOwnerActionScreen(
    val title: String, val lines: List<String>, val items: List<CoreOwnerActionItem>,
    val question: String, val defaultYes: Boolean,
)

/** One grant the core lists; [sentence] is the core's words, [counts] says it is in force now. */
data class CoreOwnerGrant(val id: String, val sentence: String, val targetKey: String?, val counts: Boolean)

sealed interface CoreOwnerActionResult<out T> {
    data class Ok<T>(val value: T) : CoreOwnerActionResult<T>
    /** The core's own refusal text. */
    data class Failed(val message: String) : CoreOwnerActionResult<Nothing>
}

/** A screen the core drew, then one yes or no. Signs nothing until the answer. */
@Composable
internal fun OwnerActionSheet(
    core: TunlionCore, request: CoreOwnerActionRequest,
    onFinished: () -> Unit,
) {
    var screen by remember(request) { mutableStateOf<CoreOwnerActionScreen?>(null) }
    var done by remember(request) { mutableStateOf<List<String>?>(null) }
    var failure by remember(request) { mutableStateOf<String?>(null) }
    var busy by remember(request) { mutableStateOf(false) }
    val kept = remember(request) { mutableStateMapOf<String, Boolean>() }
    LaunchedEffect(request) {
        when (val r = core.ownerActionBegin(request)) {
            is CoreOwnerActionResult.Ok -> { screen = r.value; r.value.items.forEach { kept[it.id] = it.keep } }
            is CoreOwnerActionResult.Failed -> failure = r.message
        }
    }
    val scope = rememberCoroutineScope()
    fun answer(consent: Boolean) {
        if (busy) return
        busy = true
        scope.launch {
            try {
                val keep = kept.filterValues { it }.keys.toList()
                when (val r = core.ownerActionAnswer(request, keep, consent)) {
                    is CoreOwnerActionResult.Ok -> done = r.value
                    is CoreOwnerActionResult.Failed -> failure = r.message
                }
            } catch (cancelled: CancellationException) { throw cancelled } finally { busy = false }
        }
    }
    val tl = LocalTl.current
    Dialog(onDismissRequest = { if (!busy) onFinished() }) {
        Box(Modifier.testTag(screenTag("owner-action"))) {
        Column(Modifier.fillMaxWidth().panel().padding(20.dp).verticalScroll(rememberScrollState()).testTag("owner-action"),
            verticalArrangement = Arrangement.spacedBy(Sp.s12)) {
            val s = screen
            when {
                failure != null -> {
                    Text(failure!!, style = TlType.body, color = tl.ink, modifier = Modifier.testTag("owner-action-failure"))
                    SecondaryButton("Close", modifier = Modifier.fillMaxWidth()) { onFinished() }
                }
                done != null -> {
                    done!!.forEach { Text(it, style = TlType.body, color = tl.ink) }
                    SecondaryButton("Close", modifier = Modifier.fillMaxWidth()) { onFinished() }
                }
                s == null -> Text("…", style = TlType.body, color = tl.sub)
                else -> {
                    Text(s.title, style = TlType.heading, color = tl.ink, modifier = Modifier.semantics { heading() })
                    s.lines.forEach { Text(it, style = TlType.body, color = tl.sub) }
                    s.items.forEach { item ->
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            TlSwitch(checked = kept[item.id] == true, enabled = item.keepable && !busy,
                                onCheckedChange = { kept[item.id] = it })
                            Spacer(Modifier.width(Sp.s12))
                            Column {
                                Text(item.text, style = TlType.body, color = tl.ink)
                                item.whyNot?.takeIf { !item.keepable }?.let { Text(it, style = TlType.body, color = tl.sub) }
                            }
                        }
                    }
                    Text(s.question, style = TlType.body, color = tl.ink)
                    Row(horizontalArrangement = Arrangement.spacedBy(Sp.s12)) {
                        SecondaryButton("No", enabled = !busy, modifier = Modifier.weight(1f)) { answer(false) }
                        PrimaryButton("Yes", busy, modifier = Modifier.weight(1f)) { answer(true) }
                    }
                }
            }
        }
        }
    }
}

/** The verbs the core accepts for a never and a grant; the core refuses anything else with its own reason. */
private val NEVER_VERBS = listOf("files", "folders", "shell")
private val GRANT_VERBS = listOf("files", "folders", "shell", "connect")

/**
 * Collects the input an owner action needs (a new name, a verb, who the grant is from)
 * and hands back a request. It asks nothing of the core and words no consequence:
 * the core draws the screen that follows.
 */
@Composable
internal fun OwnerActionAsk(
    core: TunlionCore, kind: CoreOwnerActionKind, device: CoreDevice, others: List<CoreDevice>,
    onRequest: (CoreOwnerActionRequest) -> Unit, onDismiss: () -> Unit,
) {
    val key = device.deviceKey ?: return
    val tl = LocalTl.current
    var name by remember { mutableStateOf(device.name) }
    var from by remember { mutableStateOf<CoreDevice?>(null) }
    var grants by remember { mutableStateOf<List<CoreOwnerGrant>?>(null) }
    LaunchedEffect(kind) { if (kind == CoreOwnerActionKind.REVOKE) grants = core.ownerGrants() }
    Dialog(onDismissRequest = onDismiss) {
        Box(Modifier.testTag(screenTag("owner-action-ask"))) {
        Column(Modifier.fillMaxWidth().panel().padding(20.dp).verticalScroll(rememberScrollState()).testTag("owner-action-ask"),
            verticalArrangement = Arrangement.spacedBy(Sp.s12)) {
            when (kind) {
                CoreOwnerActionKind.RENAME -> {
                    TlField(name, { name = it }, "Name")
                    PrimaryButton("Continue", false, modifier = Modifier.fillMaxWidth()) {
                        onRequest(CoreOwnerActionRequest(kind, key, newName = name.trim()))
                    }
                }
                CoreOwnerActionKind.NEVER -> NEVER_VERBS.forEach { verb ->
                    SecondaryButton(verb, modifier = Modifier.fillMaxWidth().testTag("never-$verb")) {
                        onRequest(CoreOwnerActionRequest(kind, key, verb = verb))
                    }
                }
                CoreOwnerActionKind.GRANT -> {
                    Text(device.name, style = TlType.heading, color = tl.ink)
                    others.filter { it.deviceKey != null && it.deviceKey != key }.forEach { other ->
                        SecondaryButton(other.name, modifier = Modifier.fillMaxWidth().testTag("grant-from-${other.name}")) { from = other }
                    }
                    from?.let { f ->
                        Text(f.name, style = TlType.body, color = tl.ink)
                        GRANT_VERBS.forEach { verb ->
                            SecondaryButton(verb, modifier = Modifier.fillMaxWidth().testTag("grant-$verb")) {
                                onRequest(CoreOwnerActionRequest(kind, key, verb = verb, granteeKey = f.deviceKey))
                            }
                        }
                    }
                }
                CoreOwnerActionKind.REVOKE -> grants?.filter { it.counts }?.forEach { g ->
                    SecondaryButton(g.sentence, modifier = Modifier.fillMaxWidth().testTag("revoke-grant")) {
                        onRequest(CoreOwnerActionRequest(kind, key, grant = g.id))
                    }
                }
                else -> onDismiss()
            }
            SecondaryButton("Cancel", modifier = Modifier.fillMaxWidth()) { onDismiss() }
        }
        }
    }
}
