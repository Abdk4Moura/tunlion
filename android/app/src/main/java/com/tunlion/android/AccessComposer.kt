@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package com.tunlion.android

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** What the composer starts from: empty, or a refusal's verb and target. */
internal data class RuleDraft(val kind: String = "grant", val who: AccessSelector? = null, val verb: String? = null,
    val on: AccessSelector? = null, val until: Long? = null)

/**
 * A choice in a picker: its words, what it stands for, and (for who and on) its kind, the section it
 * sits in and what it reaches now ("3 devices").
 */
internal data class Pick<T>(val text: String, val value: T, val kind: String = "", val note: String = "", val section: String = "")

/**
 * A searchable list in the sheet, built for one thumb: the choices sit above, the filter field at the
 * foot (and rides the keyboard up), so the nearest choice is always under the thumb. With [pattern],
 * typing a `*` offers the pattern itself first, with what it matches as you type.
 */
@Composable
internal fun <T> PickList(label: String, choices: List<Pick<T>>, pattern: Boolean, names: List<String>,
    search: Boolean = true, picked: T? = null, onPick: (T?, String?) -> Unit) {
    val tl = LocalTl.current
    var query by rememberSaveable(label) { mutableStateOf("") }
    val q = query.trim()
    val isPattern = pattern && q.contains('*')
    val shown = choices.filter { q.isEmpty() || isPattern || it.text.contains(q, ignoreCase = true) }
        .let { if (isPattern) it.filter { c -> AccessWords.patternMatches(q, listOf(c.text)).isNotEmpty() || c.kind == "" } else it }
    Column(Modifier.fillMaxWidth().imePadding().padding(start = Sp.s16, end = Sp.s16, bottom = Sp.s16), verticalArrangement = Arrangement.spacedBy(Sp.s8)) {
        Column(Modifier.weight(1f, fill = false).fillMaxWidth().verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(Sp.s8, Alignment.Bottom)) {
            if (isPattern) {
                val m = AccessWords.patternMatches(q, names)
                Column(Modifier.fillMaxWidth().panel(Radii.card)) {
                    PickRow(q, "pattern", if (m.isEmpty()) "no match yet; covers names made later" else "matches " + m.joinToString(", "),
                        selected = false, spoken = "Use pattern $q") { onPick(null, q) }
                }
            }
            val sections = shown.groupBy { it.section }
            sections.forEach { (section, rows) ->
                if (section.isNotEmpty()) SectionLabel(section, Modifier.padding(top = Sp.s4))
                Column(Modifier.fillMaxWidth().panel(Radii.card)) {
                    rows.forEachIndexed { i, c ->
                        if (i > 0) Hairline()
                        PickRow(c.text, c.kind, c.note, selected = c.value == picked) { onPick(c.value, null) }
                    }
                }
            }
            if (shown.isEmpty() && !isPattern) Text(
                if (pattern) "Nothing is called that. Add a * to make it a pattern, like ${q.ifEmpty { "web" }}*." else "Nothing matches.",
                style = TlType.small, color = tl.sub, modifier = Modifier.padding(Sp.s8))
        }
        if (search) TlField(query, { query = it.take(64) }, "Find $label",
            placeholder = if (pattern) "a name, or a pattern like web-*" else "type to filter")
    }
}

/** One row of a picker: the name, then its kind and live reach in the quiet colour. */
@Composable
private fun PickRow(text: String, kind: String, note: String, selected: Boolean, spoken: String? = null, onClick: () -> Unit) {
    val tl = LocalTl.current
    Row(Modifier.fillMaxWidth().heightIn(min = 52.dp).background(if (selected) tl.soft else tl.surf)
        .clickable(role = Role.Button, onClick = onClick)
        .semantics(mergeDescendants = true) {
            if (spoken != null) contentDescription = spoken
            if (selected) stateDescription = "Chosen"
        }
        .padding(horizontal = Sp.s16, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(Sp.s12)) {
        Text(text, style = TlType.body.copy(fontWeight = FontWeight.SemiBold), color = tl.ink)
        val tail = listOf(kind, note).filter { it.isNotEmpty() }.joinToString(" · ")
        if (tail.isNotEmpty()) Text(tail, style = TlType.small, color = tl.sub, maxLines = 1, overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f), textAlign = androidx.compose.ui.text.style.TextAlign.End)
    }
}

/** A group's kind as the composer reads it: devices unless the core says services. */
internal fun AccessData.servicesKind(s: AccessSelector): Boolean = when (s.type) {
    "service", "service_group" -> true
    "group" -> groups.firstOrNull { it.name == s.name }?.kind?.startsWith("service") == true
    else -> false
}

/** The selectors a slot offers: groups, @all, @default, then devices, each with what it reaches now. */
internal fun selectorChoices(data: AccessData, who: Boolean = false): List<Pick<AccessSelector>> = buildList {
    val all = data.groups.firstOrNull { it.name == "@all" }?.members ?: data.deviceNames()
    val def = data.groups.firstOrNull { it.name == "@default" }?.members.orEmpty()
    data.groups.filter { !it.computed && !(who && it.kind.startsWith("service")) }.forEach {
        val services = it.kind.startsWith("service")
        add(Pick(it.name, AccessSelector("group", it.name), if (services) "service group" else "group",
            if (services) (if (it.members.size == 1) "1 service" else "${it.members.size} services") else AccessWords.devices(it.members.size), "Groups"))
    }
    add(Pick("@all", AccessSelector.ALL, "everyone", AccessWords.devices(all.size), "Everyone"))
    add(Pick("@default", AccessSelector.DEFAULT, "in no group", def.joinToString(", ").ifEmpty { "no device now" }, "Everyone"))
    data.deviceNames().forEach { d ->
        val in_ = data.groups.filter { !it.computed && d in it.members }.map { it.name }
        add(Pick(d, AccessSelector("device", d), "device", if (in_.isEmpty()) "" else "in " + in_.joinToString(", "), "Devices"))
    }
}

/** What a verb reaches: devices, or a service. */
private fun verbNote(v: String): String = if (v == "connect") "a service" else "devices"

/**
 * A rule whose sides are of different kinds, in one plain sentence; null when they fit. A device group
 * against a service (or the reverse) is refused when picked, before any preview.
 */
internal fun kindProblem(data: AccessData, d: RuleDraft): String? {
    val who = d.who
    val on = d.on
    if (who != null && data.servicesKind(who))
        return "${who.shown} is a group of services; who must be devices."
    if (on == null) return null
    val verb = d.verb ?: return null
    val onServices = data.servicesKind(on)
    if (onServices && verb != "connect")
        return "${on.shown} is a group of services, and ${AccessWords.verb(verb)} needs devices. Pick a device or a device group, or choose connect."
    if (!onServices && verb == "connect" && on.type == "group")
        return "${on.shown} is a group of devices; connect needs a service or a service group."
    return null
}

/** The preview as two lists: who gains, who loses ("mac, pixel gain open a shell on build-1, dovm."). */
internal fun effectSides(p: AccessPreview): Pair<List<String>, List<String>> {
    fun lines(list: List<AccessGain>, one: String, many: String): List<String> =
        list.groupBy { it.verb }.flatMap { (verb, gs) ->
            gs.groupBy { it.device }.mapValues { (_, v) -> v.map { it.on }.distinct().sorted() }
                .entries.groupBy({ it.value }, { it.key }).map { (ons, devs) ->
                    devs.sorted().joinToString(", ") + " " + (if (devs.size == 1) one else many) + " " +
                        AccessWords.verb(verb) + " " + AccessWords.prep(verb) + " " + ons.joinToString(", ") + "."
                }
        }
    return lines(p.gains, "gains", "gain") to lines(p.loses, "loses", "lose")
}

/** The sentence as it stands, blanks for what is not picked yet. */
private fun sentenceOf(d: RuleDraft, untilWord: String?): String {
    val verb = d.verb
    return listOfNotNull(
        d.who?.shown ?: "who",
        if (d.kind == "never") "never" else "may",
        verb?.let { AccessWords.verb(it) } ?: "do what",
        verb?.let { AccessWords.prep(it) } ?: "on",
        d.on?.shown ?: "where",
        if (d.kind == "grant") untilWord else null,
    ).joinToString(" ")
}

/** The sentence at the top of the sheet: each word a slot, the open one marked, blanks quiet. */
@Composable
private fun SentenceLine(d: RuleDraft, untilWord: String, open: String?, warn: String?, onOpen: (String) -> Unit, onKind: () -> Unit) {
    val tl = LocalTl.current
    @Composable
    fun Word(slot: String, text: String?, blank: String) {
        val on = open == slot
        Text(text ?: blank, style = TlType.title.copy(fontWeight = if (text != null) FontWeight.SemiBold else FontWeight.Normal),
            color = if (text != null) tl.ink else tl.sub,
            modifier = Modifier.clip(Radii.sm).background(if (on) tl.soft else tl.surf)
                .border(1.dp, if (on) tl.ink else if (warn == slot) tl.bad else tl.rule, Radii.sm)
                .clickable(role = Role.Button, onClickLabel = "Choose $slot") { onOpen(slot) }
                .semantics { contentDescription = "$slot: ${text ?: "not chosen"}" }
                .padding(horizontal = 8.dp, vertical = 4.dp))
    }
    @Composable
    fun Glue(text: String) = Text(text, style = TlType.title.copy(fontWeight = FontWeight.Normal), color = tl.sub,
        modifier = Modifier.padding(vertical = 5.dp))
    FlowRow(Modifier.fillMaxWidth().padding(horizontal = Sp.s16).testTag("sentence"),
        horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Word("Who", d.who?.shown, "who")
        Text(if (d.kind == "never") "never" else "may", style = TlType.title,
            color = if (d.kind == "never") tl.bad else tl.ink,
            modifier = Modifier.clip(Radii.sm).border(1.dp, tl.rule, Radii.sm)
                .clickable(role = Role.Switch, onClickLabel = if (d.kind == "never") "Make it may" else "Make it never", onClick = onKind)
                .semantics { contentDescription = "Rule: " + (if (d.kind == "never") "never" else "may") }
                .padding(horizontal = 8.dp, vertical = 4.dp))
        Word("What", d.verb?.let { AccessWords.verb(it) }, "do what")
        Glue(d.verb?.let { AccessWords.prep(it) } ?: "on")
        Word("On", d.on?.shown, "where")
        if (d.kind == "grant") Word("Until", untilWord, "until revoked")
    }
}

/** The next blank after [slot], in sentence order (who, what, where), or null when the sentence is whole. */
private fun nextOpen(slot: String, d: RuleDraft): String? {
    val order = listOf("Who" to (d.who == null), "What" to (d.verb == null), "On" to (d.on == null))
    val at = order.indexOfFirst { it.first == slot }.coerceAtLeast(0)
    return (order.drop(at + 1) + order.take(at)).firstOrNull { it.second }?.first
}

/**
 * The composer: a sentence built from pickers (who, may / never, what, on, until), the effect from the
 * core's preview under it (who gains, who loses), and Confirm with fingerprint, live only once that
 * preview has come back. Each pick moves to the next blank, so the rule is written left to right.
 */
@Composable
internal fun ComposerSheet(core: TunlionCore, data: AccessData, start: RuleDraft, now: Long?,
    onDismiss: () -> Unit, onSaved: (String) -> Unit) {
    val tl = LocalTl.current
    val scope = rememberCoroutineScope()
    var d by remember { mutableStateOf(start) }
    var open by remember { mutableStateOf<String?>(null) }
    var preview by remember { mutableStateOf<AccessPreview?>(null) }
    var previewProblem by remember { mutableStateOf<String?>(null) }
    var saving by remember { mutableStateOf(false) }
    var refused by remember { mutableStateOf<AccessOutcome.Refused?>(null) }
    var failed by remember { mutableStateOf<String?>(null) }
    // Ends are set against the core's clock; without it only "until revoked" can be offered.
    val untils = remember(now) { if (now == null) listOf("until revoked" to null) else AccessWords.untilChoices(now) }
    val untilWord = untils.firstOrNull { it.second == d.until }?.first ?: if (now == null) "until a set time" else AccessWords.until(d.until, now)
    val clash = kindProblem(data, d)
    val complete = d.who != null && d.verb != null && d.on != null && clash == null
    val change = if (complete) AccessChange.Rule(d.kind, d.who!!, d.verb!!, d.on!!, if (d.kind == "never") null else d.until) else null
    val names = remember(data.groups, data.rules) { (data.deviceNames() + data.groups.filter { !it.computed }.map { it.name }).distinct().sorted() }
    // A pattern on the who side names devices and device groups only.
    val whoNames = remember(names) { names.filter { n -> data.groups.none { it.name == n && it.kind.startsWith("service") } } }
    LaunchedEffect(change) {
        preview = null; previewProblem = null; refused = null; failed = null
        if (change == null) return@LaunchedEffect
        delay(150)
        try { preview = AccessJson.preview(core.accessPreview(change)) }
        catch (cancelled: CancellationException) { throw cancelled
        } catch (e: AccessJson.Failure) { previewProblem = e.message
        } catch (_: Exception) { previewProblem = "The preview did not come back. Nothing was changed." }
    }
    fun picked(slot: String, next: RuleDraft) { d = next; open = nextOpen(slot, next) }
    TlSheet("new-rule", onDismiss = { if (!saving) onDismiss() }, tall = true) {
        Row(Modifier.fillMaxWidth().padding(horizontal = Sp.s16, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(AccessWords.NEW, style = TlType.title, color = tl.ink, modifier = Modifier.weight(1f).semantics { heading() })
            QuietLink(if (open != null) "Done" else "Close") { if (open != null) open = null else if (!saving) onDismiss() }
        }
        SentenceLine(d, untilWord, open, if (clash == null) null else if (d.who?.let { data.servicesKind(it) } == true) "Who" else "On", onOpen = { open = if (open == it) null else it },
            onKind = { d = d.copy(kind = if (d.kind == "never") "grant" else "never") })
        if (clash != null) Text(clash, style = TlType.small, color = tl.bad, modifier = Modifier.padding(horizontal = Sp.s16, vertical = Sp.s8)
            .testTag("clash").semantics { liveRegion = LiveRegionMode.Polite })
        Spacer(Modifier.height(Sp.s12))
        when (open) {
            "Who" -> Column(Modifier.weight(1f), verticalArrangement = Arrangement.Bottom) {
                PickList("who", selectorChoices(data, who = true), true, whoNames, picked = d.who) { s, p ->
                    picked("Who", d.copy(who = s ?: AccessSelector("pattern", p.orEmpty()))) }
            }
            "On" -> Column(Modifier.weight(1f), verticalArrangement = Arrangement.Bottom) {
                PickList("where", selectorChoices(data), true, names, picked = d.on) { s, p ->
                    picked("On", d.copy(on = s ?: AccessSelector("pattern", p.orEmpty()))) }
            }
            "What" -> Column(Modifier.weight(1f), verticalArrangement = Arrangement.Bottom) {
                PickList("what", AccessWords.VERBS.map { Pick(AccessWords.verb(it), it, "", verbNote(it)) }, false, emptyList(),
                    search = false, picked = d.verb) { v, _ -> picked("What", d.copy(verb = v)) }
            }
            "Until" -> Column(Modifier.weight(1f), verticalArrangement = Arrangement.Bottom) {
                PickList("until", untils.map { Pick(it.first, it.second) }, false, emptyList(), search = false, picked = d.until) { u, _ ->
                    d = d.copy(until = u); open = null }
            }
            else -> Column(Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(bottom = Sp.s16),
                verticalArrangement = Arrangement.spacedBy(Sp.s12)) {
                Effect(complete, clash, preview, previewProblem, d.kind == "never")
                if (saving) SigningLine(Modifier.padding(horizontal = Sp.s16))
                refused?.let { RefusalBox(it, data) }
                failed?.let { Text(it, style = TlType.small, color = tl.bad, modifier = Modifier.padding(horizontal = Sp.s16)) }
            }
        }
        if (open == null) Row(Modifier.fillMaxWidth().padding(Sp.s16), horizontalArrangement = Arrangement.spacedBy(Sp.s8)) {
            SecondaryButton("Cancel", enabled = !saving, modifier = Modifier.weight(1f)) { onDismiss() }
            PrimaryButton(AccessWords.CONFIRM, saving, enabled = change != null && preview != null,
                spoken = "${AccessWords.CONFIRM}: ${sentenceOf(d, untilWord)}", modifier = Modifier.weight(2f)) {
                val c = change ?: return@PrimaryButton
                saving = true; refused = null; failed = null
                scope.launch {
                    try {
                        val sentence = sentenceOf(d, null)
                        when (val o = AccessJson.outcome(core.accessApply(c))) {
                            AccessOutcome.Done -> onSaved("Saved: $sentence.")
                            is AccessOutcome.Queued -> onSaved(outcomeLine(o, ""))
                            is AccessOutcome.Refused -> refused = o
                        }
                    } catch (cancelled: CancellationException) { throw cancelled
                    } catch (_: Exception) { failed = "The rule could not be saved. Nothing changed."
                    } finally { saving = false }
                }
            }
        }
    }
}

/** Effect before saving: who gains, who loses, or why there is no effect yet. */
@Composable
private fun Effect(complete: Boolean, clash: String?, preview: AccessPreview?, problem: String?, never: Boolean) {
    val tl = LocalTl.current
    Column(Modifier.padding(horizontal = Sp.s16).fillMaxWidth().soft(Radii.card).border(1.dp, tl.rule, Radii.card)
        .padding(Sp.s16).testTag("effect").semantics { liveRegion = LiveRegionMode.Polite },
        verticalArrangement = Arrangement.spacedBy(6.dp)) {
        SectionLabel(AccessWords.EFFECT)
        when {
            clash != null -> Text("No effect: the rule can't be made as it stands.", style = TlType.body, color = tl.sub)
            !complete -> Text("Tap each word to choose it. Who gains or loses access shows here.", style = TlType.body, color = tl.sub)
            problem != null -> {
                Text("Refused", style = TlType.small.copy(fontWeight = FontWeight.SemiBold), color = tl.bad)
                Text(problem, style = TlType.body, color = tl.ink)
            }
            preview == null -> Text("Working out the effect…", style = TlType.body, color = tl.sub)
            else -> {
                val (gains, loses) = effectSides(preview)
                if (gains.isEmpty() && loses.isEmpty())
                    Text(if (never) "No device loses access: nothing reaches it now." else "No device gains or loses access.",
                        style = TlType.body, color = tl.ink)
                if (gains.isNotEmpty()) Side("Gains", tl.ok, gains)
                if (loses.isNotEmpty()) Side("Loses", tl.bad, loses)
            }
        }
    }
}

@Composable
private fun Side(label: String, tone: androidx.compose.ui.graphics.Color, lines: List<String>) {
    val tl = LocalTl.current
    Row(horizontalArrangement = Arrangement.spacedBy(Sp.s8)) {
        Box(Modifier.padding(top = 7.dp).size(8.dp).background(tone, Radii.badge))
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(label, style = TlType.small.copy(fontWeight = FontWeight.SemiBold), color = tl.sub)
            lines.forEach { Text(it, style = TlType.body, color = tl.ink) }
        }
    }
}

/** Save refused: the core's sentence in full, the rule it names, and that nothing changed. */
@Composable
private fun RefusalBox(o: AccessOutcome.Refused, data: AccessData) {
    val tl = LocalTl.current
    val rule = o.rule?.let { n -> data.rules.firstOrNull { it.name == n } }
    Column(Modifier.padding(horizontal = Sp.s16).fillMaxWidth().clip(Radii.card).background(tl.badBg, Radii.card)
        .padding(Sp.s16).testTag("refusal").semantics { liveRegion = LiveRegionMode.Assertive },
        verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text("Not saved", style = TlType.small.copy(fontWeight = FontWeight.SemiBold), color = tl.bad)
        Text(o.message, style = TlType.body, color = tl.ink)
        if (rule != null) Text("By rule: " + AccessWords.shown(rule), style = TlType.small, color = tl.sub)
        Text("Nothing changed.", style = TlType.small, color = tl.sub)
    }
}
