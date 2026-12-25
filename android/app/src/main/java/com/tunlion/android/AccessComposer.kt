@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package com.tunlion.android

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** What the composer starts from: empty, or a refusal's verb and target. */
internal data class RuleDraft(val kind: String = "grant", val who: AccessSelector? = null, val verb: String? = null,
    val on: AccessSelector? = null, val until: Long? = null)

/** One slot of the composer: its label and the picked word; tapped, its searchable list. */
@Composable
internal fun Slot(label: String, value: String?, onClick: () -> Unit) {
    val tl = LocalTl.current
    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).clickable(onClickLabel = "Choose $label", role = Role.Button, onClick = onClick)
        .padding(horizontal = Sp.s16), verticalAlignment = Alignment.CenterVertically) {
        Text(label, style = TlType.small, color = tl.sub, modifier = Modifier.width(64.dp))
        Text(value ?: "Choose…", style = TlType.body.copy(fontWeight = if (value != null) FontWeight.SemiBold else FontWeight.Normal),
            color = if (value != null) tl.ink else tl.sub, modifier = Modifier.weight(1f))
    }
}

/** A choice in a picker: its words and what it stands for. */
internal data class Pick<T>(val text: String, val value: T)

/** A searchable list in the sheet: a filter field, then the matching choices. */
@Composable
internal fun <T> PickList(label: String, choices: List<Pick<T>>, pattern: Boolean, names: List<String>,
    onPick: (T?, String?) -> Unit) {
    val tl = LocalTl.current
    var query by rememberSaveable { mutableStateOf("") }
    Column(Modifier.padding(horizontal = Sp.s16), verticalArrangement = Arrangement.spacedBy(Sp.s8)) {
        TlField(query, { query = it.take(64) }, if (pattern) "Find, or type a pattern like web-*" else "Find $label")
        if (pattern && query.contains('*')) {
            val m = AccessWords.patternMatches(query, names)
            Text("Names that match now: " + m.joinToString(", ").ifEmpty { "none yet" }, style = TlType.small, color = tl.sub)
            SecondaryButton("Use pattern $query") { onPick(null, query) }
        }
        val shown = choices.filter { query.isBlank() || it.text.contains(query.removeSuffix("*").trim(), ignoreCase = true) }
        Column(Modifier.fillMaxWidth().panel()) {
            shown.forEachIndexed { i, c ->
                if (i > 0) Hairline()
                Text(c.text, style = TlType.body, color = tl.ink, modifier = Modifier.fillMaxWidth()
                    .clickable(role = Role.Button) { onPick(c.value, null) }.padding(horizontal = Sp.s16, vertical = 13.dp))
            }
            if (shown.isEmpty()) Text("Nothing matches.", style = TlType.small, color = tl.sub, modifier = Modifier.padding(Sp.s16))
        }
    }
}

/** The selectors a slot offers: groups, @all, @default, then devices. */
internal fun selectorChoices(data: AccessData): List<Pick<AccessSelector>> = buildList {
    data.groups.filter { !it.computed }.forEach { add(Pick("${it.name} (group)", AccessSelector("group", it.name))) }
    add(Pick("@all (everyone)", AccessSelector.ALL))
    add(Pick("@default (ungrouped)", AccessSelector.DEFAULT))
    data.deviceNames().forEach { add(Pick("$it (device)", AccessSelector("device", it))) }
}

/**
 * The composer: a sentence built from pickers (who, may / never, what, on, until), the effect from the
 * core's preview under it, and Confirm with fingerprint, live only once that preview has come back.
 */
@Composable
internal fun ComposerSheet(core: TunlionCore, data: AccessData, start: RuleDraft, now: Long,
    onDismiss: () -> Unit, onSaved: (String) -> Unit) {
    val tl = LocalTl.current
    val scope = rememberCoroutineScope()
    var d by remember { mutableStateOf(start) }
    var open by remember { mutableStateOf<String?>(null) }
    var effect by remember { mutableStateOf<List<String>?>(null) }
    var previewProblem by remember { mutableStateOf<String?>(null) }
    var saving by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<String?>(null) }
    val untils = remember(now) { AccessWords.untilChoices(now) }
    val complete = d.who != null && d.verb != null && d.on != null
    val change = if (complete) AccessChange.Rule(d.kind, d.who!!, d.verb!!, d.on!!, if (d.kind == "never") null else d.until) else null
    LaunchedEffect(change) {
        effect = null; previewProblem = null
        if (change == null) return@LaunchedEffect
        delay(150)
        try { effect = AccessWords.effect(AccessJson.preview(core.accessPreview(change))) }
        catch (cancelled: CancellationException) { throw cancelled
        } catch (e: AccessJson.Failure) { previewProblem = e.message
        } catch (_: Exception) { previewProblem = "The preview did not come back." }
    }
    TlSheet(onDismiss = { if (!saving) onDismiss() }, tall = true) {
        Row(Modifier.fillMaxWidth().padding(horizontal = Sp.s16, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(AccessWords.NEW, style = TlType.title, color = tl.ink, modifier = Modifier.weight(1f).semantics { heading() })
            QuietLink("Close") { if (!saving) onDismiss() }
        }
        Column(Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(bottom = Sp.s16), verticalArrangement = Arrangement.spacedBy(Sp.s12)) {
            when (open) {
                "who" -> PickList("who", selectorChoices(data), true, data.deviceNames()) { s, p ->
                    d = d.copy(who = s ?: AccessSelector("pattern", p.orEmpty())); open = null }
                "on" -> PickList("target", selectorChoices(data), true, data.deviceNames()) { s, p ->
                    d = d.copy(on = s ?: AccessSelector("pattern", p.orEmpty())); open = null }
                "what" -> PickList("what", AccessWords.VERBS.map { Pick(AccessWords.verb(it), it) }, false, emptyList()) { v, _ ->
                    d = d.copy(verb = v); open = null }
                "until" -> PickList("until", untils.map { Pick(it.first, it) }, false, emptyList()) { u, _ ->
                    d = d.copy(until = u?.second); open = null }
                else -> {
                    Column(Modifier.padding(horizontal = Sp.s16).fillMaxWidth().panel()) {
                        Slot("Who", d.who?.let { "${it.shown} (${it.kindWord})" }) { open = "who" }
                        Hairline()
                        Row(Modifier.padding(horizontal = Sp.s16, vertical = 6.dp), verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(Sp.s8)) {
                            Text("Rule", style = TlType.small, color = tl.sub, modifier = Modifier.width(56.dp))
                            AccessChip("may", selected = d.kind == "grant") { d = d.copy(kind = "grant") }
                            AccessChip("never", selected = d.kind == "never") { d = d.copy(kind = "never") }
                        }
                        Hairline()
                        Slot("What", d.verb?.let { AccessWords.verb(it) }) { open = "what" }
                        Hairline()
                        Slot("On", d.on?.let { "${it.shown} (${it.kindWord})" }) { open = "on" }
                        if (d.kind == "grant") {
                            Hairline()
                            Slot("Until", untils.firstOrNull { it.second == d.until }?.first ?: AccessWords.until(d.until, now)) { open = "until" }
                        }
                    }
                    Column(Modifier.padding(horizontal = Sp.s16).fillMaxWidth().soft(Radii.card).padding(Sp.s16).testTag("effect"),
                        verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        SectionLabel(AccessWords.EFFECT)
                        val lines = when {
                            !complete -> listOf("Pick who, what and on to see who gains or loses access.")
                            previewProblem != null -> listOf(previewProblem.orEmpty())
                            effect == null -> listOf("Working out the effect…")
                            else -> effect.orEmpty()
                        }
                        lines.forEach { Text(it, style = TlType.body, color = tl.ink) }
                    }
                    result?.let { Text(it, style = TlType.small, color = tl.bad, modifier = Modifier.padding(horizontal = Sp.s16)) }
                    Column(Modifier.padding(horizontal = Sp.s16)) {
                        PrimaryButton(AccessWords.CONFIRM, saving, enabled = change != null && effect != null) {
                            val c = change ?: return@PrimaryButton
                            saving = true
                            scope.launch {
                                try {
                                    val sentence = "${c.who.shown} ${if (c.kind == "never") "never" else "may"} ${AccessWords.verb(c.verb)} ${AccessWords.prep(c.verb)} ${c.on.shown}"
                                    when (val o = AccessJson.outcome(core.accessApply(c))) {
                                        AccessOutcome.Done -> onSaved("Saved: $sentence.")
                                        is AccessOutcome.Queued -> onSaved(outcomeLine(o, ""))
                                        is AccessOutcome.Refused -> result = o.message
                                    }
                                } catch (cancelled: CancellationException) { throw cancelled
                                } catch (_: Exception) { result = "The rule could not be saved. Nothing changed."
                                } finally { saving = false }
                            }
                        }
                    }
                }
            }
        }
    }
}
