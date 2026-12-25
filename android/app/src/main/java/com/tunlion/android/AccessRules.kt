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
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** The rules and groups the core reported, read together, and a way to read them again. */
@Stable
internal class AccessData(private val core: TunlionCore) {
    var rules by mutableStateOf<List<AccessRule>>(emptyList())
    var groups by mutableStateOf<List<AccessGroup>>(emptyList())
    var refusal by mutableStateOf<AccessRefusal?>(null)
    /** The core's words when it could not answer (null: it answered). */
    var problem by mutableStateOf<String?>(null)
    var loaded by mutableStateOf(false)
    /** The core's clock at the last read: ends and time left are worded against it, never the phone's. */
    var now by mutableStateOf<Long?>(null)

    suspend fun load() {
        try {
            val r = core.accessRules()
            rules = AccessJson.rules(r)
            now = AccessJson.now(r)
            groups = AccessJson.groups(core.accessGroups())
            refusal = AccessJson.refusal(core.accessLastRefusal())
            problem = null
        } catch (cancelled: CancellationException) { throw cancelled
        } catch (e: AccessJson.Failure) { problem = e.message
        } catch (_: Exception) { problem = "The core did not answer. Nothing was changed." }
        loaded = true
    }

    /**
     * Every device the core reported: members of device groups (never a service group's services), and the
     * matches on rule sides that name devices.
     */
    fun deviceNames(extra: List<String> = emptyList()): List<String> {
        fun devicesSide(t: String) = t != "service" && t != "service_group"
        val fromGroups = groups.filter { it.kind == "devices" }.flatMap { it.members }
        val fromRules = rules.flatMap { r ->
            (if (devicesSide(r.who.type)) r.whoMatches else emptyList()) + (if (devicesSide(r.on.type)) r.onMatches else emptyList())
        }
        return (fromGroups + fromRules + extra).distinct().sorted()
    }
}

@Composable
internal fun rememberAccess(core: TunlionCore): AccessData {
    val data = remember(core) { AccessData(core) }
    LaunchedEffect(core) { data.load() }
    return data
}

/** A change's answer in a line, and whether it happened. Queued is never shown as done. */
internal fun outcomeLine(o: AccessOutcome, done: String): String = when (o) {
    AccessOutcome.Done -> done
    is AccessOutcome.Queued -> "Queued: waiting for owner proof. Nothing has changed yet."
    is AccessOutcome.Refused -> o.message
}

/** The app's own chip: a hairline pill, ink text; selected fills soft. With a remove mark when [onRemove]. */
@Composable
internal fun AccessChip(text: String, selected: Boolean = false, enabled: Boolean = true, spoken: String? = null,
    onRemove: (() -> Unit)? = null, onClick: (() -> Unit)? = null) {
    val tl = LocalTl.current
    Row(Modifier.heightIn(min = 36.dp).clip(Radii.control)
        .background(if (selected) tl.soft else tl.surf, Radii.control)
        .border(1.dp, if (selected) tl.ink else tl.rule, Radii.control)
        .then(if (onClick != null) Modifier.clickable(enabled = enabled, role = Role.Tab, onClick = onClick) else Modifier)
        .semantics { if (selected) stateDescription = "Selected"; if (spoken != null) contentDescription = spoken }
        .padding(start = 12.dp, end = if (onRemove != null) 4.dp else 12.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Text(text, style = TlType.small.copy(fontWeight = FontWeight.SemiBold), color = if (enabled) tl.ink else tl.sub)
        if (onRemove != null) Box(Modifier.size(32.dp).clip(Radii.control)
            .clickable(enabled = enabled, role = Role.Button, onClick = onRemove)
            .semantics { contentDescription = "Remove from $text" }, contentAlignment = Alignment.Center) {
            Icon(Icons.Outlined.Close, null, Modifier.size(14.dp), tint = tl.sub)
        }
    }
}

/** The small never tag: the bad colour on its fill, with the word itself. */
@Composable
internal fun NeverTag() {
    val tl = LocalTl.current
    Text("never", style = TlType.small.copy(fontWeight = FontWeight.SemiBold), color = tl.bad,
        modifier = Modifier.background(tl.badBg, Radii.badge).padding(horizontal = 5.dp, vertical = 1.dp))
}

/**
 * A rule's sentence in the core's words (the CLI's `sentence`, one wording for both apps):
 * "everyone may open a shell on servers", "everyone, including paired people, never opens a shell on servers".
 * A never's "never" carries the bad tone.
 */
@Composable
internal fun RuleSentence(r: AccessRule, modifier: Modifier = Modifier) {
    val tl = LocalTl.current
    val text = AccessWords.shown(r)
    val at = if (r.never) Regex("""\bnever\b""").find(text) else null
    // One flowing line, so a long name wraps like a sentence, never into columns.
    Text(buildAnnotatedString {
        if (at == null) append(text) else {
            append(text.substring(0, at.range.first))
            withStyle(SpanStyle(fontWeight = FontWeight.SemiBold, color = tl.bad, background = tl.badBg)) { append(at.value) }
            append(text.substring(at.range.last + 1))
        }
    }, style = TlType.body, color = tl.ink, modifier = modifier)
}

/** It has an end and counts now: Extend and End now ride on its row. */
private val AccessRule.ends: Boolean get() = until != null && !never && counts

/** The words an open rule shows, so the screen and its tests read the same sentences. */
internal object RuleWords {
    const val WINS_ALWAYS = "Wins over every grant, whenever it was made."
    const val CUTS_NOTHING = "Cuts nothing now. It still holds if a matching grant is made later."
    const val NO_DEVICE = "No device now. It reaches any that comes to match."
    const val SHOW_NEVER = "Show the never rule"
    const val SHOW_GRANT = "Show that grant"
    const val EXTEND = "Extend 1 hour"
    const val END = "End now"
    const val DISCARD = "Discard"
    const val EMPTY_TITLE = "No rules yet"
    const val EMPTY_LINE = "A rule is one sentence: who may do what, on which devices. Until there is one, each device allows only what it allows itself."
    val EXAMPLES = listOf("laptops may open a shell on servers", "@all may send files to pixel", "guests never open a shell on servers")
    const val ERROR_TITLE = "The rules could not be read"
    const val ERROR_LINE = "Access still follows the rules each device holds; only this view is missing."
    const val TRY_AGAIN = "Try again"

    /** "Who", "Pattern web-*", "@all", "@default"; "On" likewise. */
    fun head(sel: AccessSelector, plain: String, never: Boolean = false): String = when (sel.type) {
        "pattern" -> "Pattern ${sel.name}"
        // A never on @all covers paired people too, not only the members listed.
        "all" -> if (never) "${sel.shown}, including paired people" else sel.shown
        "default" -> sel.shown
        else -> plain
    }

    /** "Cut for guest-ipad: a never rule wins over this grant." */
    fun cutLine(cut: List<String>): String =
        "Cut for " + (if (cut.size <= 2) cut.joinToString(" and ") else "${cut.size} devices") + ": a never rule wins over this grant."

    /** The grants a never cuts now. */
    fun cuts(never: AccessRule, all: List<AccessRule>): List<AccessRule> = all.filter { never.name in it.overriddenBy && it.counts }

    /** "Cuts: @all may open a shell on servers, for guest-ipad." */
    fun cutsLine(never: AccessRule, all: List<AccessRule>): String {
        val grants = cuts(never, all)
        if (grants.isEmpty()) return CUTS_NOTHING
        return "Cuts: " + grants.joinToString("; ") { g ->
            AccessWords.shown(g) + ", for " + never.whoMatches.filter { it in g.whoMatches }.joinToString(", ")
        } + "."
    }

    /** "In force until revoked · signed by mac", "In force, 3 h 25 min left · signed by mac". */
    fun record(r: AccessRule, now: Long?): String {
        val state = when {
            r.queued -> "Not in force: waits for owner proof"
            r.until != null && now != null -> "In force, " + left(r.until, now)
            r.until != null -> "In force until a set end"
            else -> "In force until revoked"
        }
        return if (r.signedBy.isNotEmpty()) "$state · signed by ${r.signedBy}" else state
    }

    /** "3 h 25 min left", "40 min left", "ended". */
    fun left(until: Long, now: Long): String {
        val m = (until - now) / 60
        return when {
            m <= 0 -> "ended"
            m < 60 -> "$m min left"
            m % 60 == 0L -> "${m / 60} h left"
            else -> "${m / 60} h ${m % 60} min left"
        }
    }
}

/** One side of an open rule: its head and count, then every device it matches now; a device a never cuts is struck. */
@Composable
private fun NameSide(head: String, names: List<String>, cut: List<String> = emptyList()) {
    val tl = LocalTl.current
    Column(Modifier.fillMaxWidth().semantics(mergeDescendants = true) {}, verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text("$head · ${names.size}", style = TlType.small.copy(fontWeight = FontWeight.SemiBold), color = tl.sub)
        if (names.isEmpty()) Text(RuleWords.NO_DEVICE, style = TlType.small, color = tl.sub)
        else FlowRow(horizontalArrangement = Arrangement.spacedBy(Sp.s12), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            names.forEach { n ->
                val gone = n in cut
                Text(n, style = TlType.mono.copy(textDecoration = if (gone) TextDecoration.LineThrough else null),
                    color = if (gone) tl.bad else tl.ink,
                    modifier = if (gone) Modifier.semantics { contentDescription = "$n, cut by a never rule" } else Modifier)
            }
        }
    }
}

/** A small text action on a rule row: a 40 dp target, semibold, ink (or the bad tone for End now). */
@Composable
private fun RowAction(text: String, enabled: Boolean, spoken: String, bad: Boolean = false, onClick: () -> Unit) {
    val tl = LocalTl.current
    Box(Modifier.heightIn(min = 40.dp).clip(Radii.control).clickable(enabled = enabled, role = Role.Button, onClick = onClick)
        .semantics { contentDescription = spoken }.padding(horizontal = Sp.s8), contentAlignment = Alignment.Center) {
        Text(text, style = TlType.small.copy(fontWeight = FontWeight.SemiBold), color = if (!enabled) tl.sub else if (bad) tl.bad else tl.ink)
    }
}

/**
 * One rule: its sentence and live counts, then what the sentence alone does not say (a cut, a never's weight, an
 * end, a wait for owner proof) with its one action in reach without opening it. Tapped, exactly who and what it
 * matches now, by name, and the rule that cuts it or that it cuts.
 */
@Composable
internal fun RuleRow(r: AccessRule, all: List<AccessRule>, expanded: Boolean, busy: Boolean, now: Long?,
    onToggle: () -> Unit, onAct: (AccessChange, String) -> Unit, onShow: (String) -> Unit = {}) {
    val tl = LocalTl.current
    val except = AccessWords.except(r, all)
    val cut = AccessWords.overriddenFor(r, all)
    Column(Modifier.fillMaxWidth().testTag("rule:${r.name}")
        .background(if (expanded) tl.soft.copy(alpha = 0.5f) else androidx.compose.ui.graphics.Color.Transparent)
        .clickable(onClickLabel = if (expanded) "Hide matches" else "Show matches", role = Role.Button, onClick = onToggle)
        .semantics { stateDescription = if (expanded) "Expanded" else "Collapsed" }
        .padding(start = Sp.s16, end = Sp.s16, top = 12.dp, bottom = if (r.queued || r.ends) 4.dp else 12.dp),
        verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Row(verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(Sp.s12)) {
            val counts = AccessWords.counts(r)
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                RuleSentence(r)
                if (counts.length > 9) Text(counts, style = TlType.mono, color = tl.sub)
                if (except != null) Text(except, style = TlType.small, color = tl.bad)
                if (r.never) Text(AccessWords.WINS, style = TlType.small, color = tl.sub)
                if (r.until != null && !r.queued && now != null) Text(AccessWords.until(r.until, now) + " · " + RuleWords.left(r.until, now),
                    style = TlType.small, color = tl.ink)
                if (r.queued) Text(AccessWords.QUEUED, style = TlType.small.copy(fontWeight = FontWeight.SemiBold), color = tl.accText)
            }
            if (counts.length <= 9) Text(counts, style = TlType.mono, color = tl.sub,
                modifier = Modifier.semantics { contentDescription = "${AccessWords.devices(r.whoMatches.size)} to ${AccessWords.devices(r.onMatches.size)}" })
        }
        // Allowances: one person let through this never anyway, each with End now; the never stays.
        r.allowances.forEach { a ->
            Row(Modifier.fillMaxWidth().testTag("allowance:${a.name}"), verticalAlignment = Alignment.CenterVertically) {
                Text(AccessWords.allowedAnyway(a, now), style = TlType.small, color = tl.ink, modifier = Modifier.weight(1f))
                RowAction(RuleWords.END, !busy, "End now: ${a.subject} allowed anyway on ${a.device}", bad = true) {
                    onAct(AccessChange.Revoke(a.name), "Ended: ${a.subject} is no longer allowed anyway on ${a.device}.")
                }
            }
        }
        // The one-tap actions: on the row, never behind the expand.
        if (r.ends) Row(Modifier.offset(x = (-8).dp), horizontalArrangement = Arrangement.spacedBy(Sp.s4)) {
            if (now != null) RowAction(RuleWords.EXTEND, !busy, "Extend by 1 hour: ${AccessWords.shown(r)}") {
                onAct(AccessChange.Extend(r.name, maxOf(r.until ?: now, now) + 3600), "Extended by 1 hour.")
            }
            RowAction(RuleWords.END, !busy, "End now: ${AccessWords.shown(r)}", bad = true) {
                onAct(AccessChange.Revoke(r.name), "Ended: ${AccessWords.shown(r)}.")
            }
        }
        if (r.queued) Row(Modifier.fillMaxWidth().padding(top = 6.dp, bottom = 8.dp), horizontalArrangement = Arrangement.spacedBy(Sp.s8),
            verticalAlignment = Alignment.CenterVertically) {
            RowAction(RuleWords.DISCARD, !busy, "Discard queued rule: ${AccessWords.shown(r)}") {
                onAct(AccessChange.Discard(r.name), "Discarded.")
            }
            Spacer(Modifier.weight(1f))
            PrimaryButton(AccessWords.CONFIRM, busy, modifier = Modifier) { onAct(AccessChange.Confirm(r.name), "Confirmed: ${AccessWords.shown(r)}.") }
        }
        AnimatedVisibility(expanded, enter = expandVertically() + fadeIn(), exit = shrinkVertically() + fadeOut()) {
            Column(Modifier.fillMaxWidth().padding(top = 8.dp, bottom = 4.dp).background(tl.bg, Radii.card).border(1.dp, tl.rule, Radii.card)
                .padding(Sp.s12), verticalArrangement = Arrangement.spacedBy(Sp.s12)) {
                NameSide(RuleWords.head(r.who, "Who", r.never), r.whoMatches, cut)
                NameSide(RuleWords.head(r.on, "On"), r.onMatches)
                if (cut.isNotEmpty()) Column {
                    Text(RuleWords.cutLine(cut), style = TlType.small, color = tl.ink)
                    AccessWords.overriding(r, all).firstOrNull()?.let { n ->
                        RowAction(RuleWords.SHOW_NEVER, true, "Show the never rule: ${AccessWords.shown(n)}") { onShow(n.name) }
                    }
                }
                if (r.never) Column {
                    Text(RuleWords.cutsLine(r, all), style = TlType.small, color = tl.ink)
                    RuleWords.cuts(r, all).firstOrNull()?.let { g ->
                        RowAction(RuleWords.SHOW_GRANT, true, "Show that grant: ${AccessWords.shown(g)}") { onShow(g.name) }
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(RuleWords.record(r, now), style = TlType.small, color = tl.sub, modifier = Modifier.weight(1f))
                    if (r.counts) RowAction("Revoke", !busy, "Revoke: ${AccessWords.shown(r)}", bad = true) {
                        onAct(AccessChange.Revoke(r.name), "Revoked: ${AccessWords.shown(r)}.")
                    }
                }
            }
        }
    }
}

/** "Refused action": the refusal in the core's words, linking to its rule or to Add a rule. */
@Composable
internal fun RefusedCard(refusal: AccessRefusal, rules: List<AccessRule>, onViewRule: (AccessRule) -> Unit, onAdd: () -> Unit) {
    val tl = LocalTl.current
    val rule = refusal.rule?.let { n -> rules.firstOrNull { it.name == n } }
    Column(Modifier.fillMaxWidth().panel().testTag("refused").padding(Sp.s16), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(AccessWords.REFUSED, style = TlType.heading, color = tl.ink, modifier = Modifier.semantics { heading() })
        Text(refusal.message, style = TlType.body, color = tl.ink)
        Row(horizontalArrangement = Arrangement.spacedBy(Sp.s8)) {
            if (rule != null) QuietLink("View rule") { onViewRule(rule) }
            QuietLink(AccessWords.ADD) { onAdd() }
        }
    }
}

/** The Rules screen: "Who can do what". */
@Composable
internal fun RulesScreen(core: TunlionCore, onGroups: () -> Unit, openComposer: Boolean = false, now: (() -> Long)? = null,
    openRule: String? = null) {
    val tl = LocalTl.current
    val data = rememberAccess(core)
    val scope = rememberCoroutineScope()
    var expanded by rememberSaveable { mutableStateOf(openRule) }
    var busy by remember { mutableStateOf(false) }
    var signing by remember { mutableStateOf(false) }
    var notice by remember { mutableStateOf<String?>(null) }
    var draft by remember { mutableStateOf(if (openComposer) RuleDraft() else null) }
    fun act(change: AccessChange, done: String) {
        if (busy) return
        busy = true
        // Every change but a discard is signed by the chip key: its prompt is up until the core answers.
        signing = change !is AccessChange.Discard
        scope.launch {
            try {
                val o = AccessJson.outcome(core.accessApply(change))
                notice = outcomeLine(o, done)
                if (o is AccessOutcome.Refused) data.refusal = AccessRefusal(o.message, o.rule)
                data.load()
            } catch (cancelled: CancellationException) { throw cancelled
            } catch (_: Exception) { notice = "The change could not finish. Nothing is shown as done." }
            finally { busy = false; signing = false }
        }
    }
    Column(verticalArrangement = Arrangement.spacedBy(Sp.s16)) {
        Text(AccessWords.SUB, style = TlType.body, color = tl.sub)
        if (signing) SigningLine()
        notice?.let { NoticeLine(it) { notice = null } }
        data.refusal?.let { ref ->
            RefusedCard(ref, data.rules, onViewRule = { expanded = it.name }, onAdd = {
                val r = ref.rule?.let { n -> data.rules.firstOrNull { it.name == n } }
                draft = RuleDraft(verb = r?.verb, on = r?.on)
            })
        }
        val waiting = data.rules.any { it.queued }
        when {
            !data.loaded -> SecondaryText("Reading the rules…")
            data.problem != null -> Column(Modifier.fillMaxWidth().panel().testTag("rules-error").padding(Sp.s16),
                verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(RuleWords.ERROR_TITLE, style = TlType.heading, color = tl.ink, modifier = Modifier.semantics { heading() })
                Text(data.problem.orEmpty(), style = TlType.small, color = tl.sub)
                Text(RuleWords.ERROR_LINE, style = TlType.small, color = tl.sub)
                SecondaryButton(RuleWords.TRY_AGAIN, enabled = !busy, spoken = "Read the rules again", modifier = Modifier.padding(top = 6.dp)) {
                    scope.launch { data.load() }
                }
            }
            data.rules.isEmpty() -> Column(Modifier.fillMaxWidth().padding(top = Sp.s8), verticalArrangement = Arrangement.spacedBy(Sp.s8)) {
                Text(RuleWords.EMPTY_TITLE, style = TlType.heading, color = tl.ink, modifier = Modifier.semantics { heading() })
                Text(RuleWords.EMPTY_LINE, style = TlType.small, color = tl.sub)
                Column(Modifier.padding(vertical = 4.dp)) { RuleWords.EXAMPLES.forEach { Text(it, style = TlType.mono, color = tl.sub) } }
                PrimaryButton("+ ${AccessWords.ADD}") { draft = RuleDraft() }
            }
            else -> Column(verticalArrangement = Arrangement.spacedBy(Sp.s8)) {
                // A queued rule's Confirm is the screen's one primary action; then Add a rule steps back.
                if (waiting) SecondaryButton("+ ${AccessWords.ADD}") { draft = RuleDraft() }
                else PrimaryButton("+ ${AccessWords.ADD}") { draft = RuleDraft() }
                SectionLabel("Who can do what · ${data.rules.size} " + if (data.rules.size == 1) "rule" else "rules", Modifier.padding(start = 4.dp, top = Sp.s8))
                Column(Modifier.fillMaxWidth().panel().clip(Radii.panel)) {
                    data.rules.forEachIndexed { i, r ->
                        if (i > 0) Hairline()
                        RuleRow(r, data.rules, expanded == r.name, busy, now?.invoke() ?: data.now, onToggle = { expanded = if (expanded == r.name) null else r.name },
                            onAct = ::act, onShow = { expanded = it })
                    }
                }
                QuietLink("Groups") { onGroups() }
            }
        }
    }
    draft?.let { d ->
        ComposerSheet(core, data, d, now?.invoke() ?: data.now, onDismiss = { draft = null }, onSaved = { line -> draft = null; notice = line; scope.launch { data.load() } })
    }
}

/** A change waiting on the chip key's fingerprint prompt: said, so the wait is never silent. */
@Composable
internal fun SigningLine(modifier: Modifier = Modifier) {
    val tl = LocalTl.current
    Text(AccessWords.SIGNING, style = TlType.small, color = tl.sub, modifier = modifier.testTag("signing").semantics {
        liveRegion = androidx.compose.ui.semantics.LiveRegionMode.Polite })
}

@Composable
internal fun NoticeLine(text: String, onDismiss: () -> Unit) {
    val tl = LocalTl.current
    Row(Modifier.fillMaxWidth().soft(Radii.control).padding(start = Sp.s12), verticalAlignment = Alignment.CenterVertically) {
        Text(text, style = TlType.small, color = tl.ink, modifier = Modifier.weight(1f).semantics {
            liveRegion = androidx.compose.ui.semantics.LiveRegionMode.Polite })
        QuietLink("Dismiss") { onDismiss() }
    }
}
