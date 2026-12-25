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

/** The rules and groups the core reported, read together, and a way to read them again. */
@Stable
internal class AccessData(private val core: TunlionCore) {
    var rules by mutableStateOf<List<AccessRule>>(emptyList())
    var groups by mutableStateOf<List<AccessGroup>>(emptyList())
    var refusal by mutableStateOf<AccessRefusal?>(null)
    /** The core's words when it could not answer (null: it answered). */
    var problem by mutableStateOf<String?>(null)
    var loaded by mutableStateOf(false)

    suspend fun load() {
        try {
            rules = AccessJson.rules(core.accessRules())
            groups = AccessJson.groups(core.accessGroups())
            refusal = AccessJson.refusal(core.accessLastRefusal())
            problem = null
        } catch (cancelled: CancellationException) { throw cancelled
        } catch (e: AccessJson.Failure) { problem = e.message
        } catch (_: Exception) { problem = "The core did not answer. Nothing was changed." }
        loaded = true
    }

    /** Every name the core reported: members of @all and of each group, and the devices rules name. */
    fun deviceNames(extra: List<String> = emptyList()): List<String> =
        (groups.flatMap { it.members } + rules.flatMap { it.whoMatches + it.onMatches } + extra).distinct().sorted()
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

/** A rule's sentence with its subject and target in bold: "@all may open a shell on servers". */
@Composable
internal fun RuleSentence(r: AccessRule, modifier: Modifier = Modifier) {
    val tl = LocalTl.current
    // One flowing line, so a long name wraps like a sentence, never into columns.
    Text(buildAnnotatedString {
        withStyle(SpanStyle(fontWeight = FontWeight.SemiBold)) { append(r.who.shown) }
        if (r.never) {
            append(" ")
            withStyle(SpanStyle(fontWeight = FontWeight.SemiBold, color = tl.bad, background = tl.badBg)) { append("\u00a0never\u00a0") }
            append(" ")
        } else append(" may ")
        append(AccessWords.verb(r.verb) + " " + AccessWords.prep(r.verb) + " ")
        withStyle(SpanStyle(fontWeight = FontWeight.SemiBold)) { append(r.on.shown) }
    }, style = TlType.body, color = tl.ink, modifier = modifier)
}

/**
 * One rule: its sentence and live counts; tapped, exactly who and what it matches now, and its
 * actions (Revoke; Extend and End now with an end; Discard and Confirm with fingerprint when queued).
 */
@Composable
internal fun RuleRow(r: AccessRule, all: List<AccessRule>, expanded: Boolean, busy: Boolean, now: Long,
    onToggle: () -> Unit, onAct: (AccessChange, String) -> Unit) {
    val tl = LocalTl.current
    val except = AccessWords.except(r, all)
    Column(Modifier.fillMaxWidth().testTag("rule:${r.name}")
        .clickable(onClickLabel = if (expanded) "Hide matches" else "Show matches", role = Role.Button, onClick = onToggle)
        .semantics { stateDescription = if (expanded) "Expanded" else "Collapsed" }
        .padding(horizontal = Sp.s16, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(Sp.s12)) {
            val counts = AccessWords.counts(r)
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                RuleSentence(r)
                if (counts.length > 9) Text(counts, style = TlType.mono, color = tl.sub)
                if (except != null) Text(except, style = TlType.small, color = tl.bad)
                if (r.never) Text(AccessWords.WINS, style = TlType.small, color = tl.sub)
                if (r.until != null && !r.queued) Text(AccessWords.until(r.until, now), style = TlType.small, color = tl.accText)
                if (r.queued) Text(AccessWords.QUEUED, style = TlType.small.copy(fontWeight = FontWeight.SemiBold), color = tl.warnText)
            }
            if (counts.length <= 9) Text(counts, style = TlType.mono, color = tl.sub,
                modifier = Modifier.semantics { contentDescription = "${AccessWords.devices(r.whoMatches.size)} to ${AccessWords.devices(r.onMatches.size)}" })
        }
        AnimatedVisibility(expanded, enter = expandVertically() + fadeIn(), exit = shrinkVertically() + fadeOut()) {
            Column(Modifier.padding(top = 6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                AccessWords.matchLines(r, all).forEach { Text(it, style = TlType.small, color = tl.sub) }
                Row(horizontalArrangement = Arrangement.spacedBy(Sp.s8), verticalAlignment = Alignment.CenterVertically) {
                    when {
                        r.queued -> {
                            QuietLink("Discard") { onAct(AccessChange.Discard(r.name), "Discarded.") }
                            Spacer(Modifier.weight(1f))
                            PrimaryButton(AccessWords.CONFIRM, busy, modifier = Modifier) { onAct(AccessChange.Confirm(r.name), "Confirmed: ${AccessWords.shown(r)}.") }
                        }
                        r.until != null && r.counts -> {
                            SecondaryButton("Extend", enabled = !busy, spoken = "Extend by 1 hour", modifier = Modifier.weight(1f)) {
                                onAct(AccessChange.Extend(r.name, maxOf(r.until, now) + 3600), "Extended by 1 hour.")
                            }
                            SecondaryButton("End now", enabled = !busy, destructive = true, modifier = Modifier.weight(1f)) {
                                onAct(AccessChange.Revoke(r.name), "Ended: ${AccessWords.shown(r)}.")
                            }
                        }
                        r.counts -> QuietLink("Revoke") { onAct(AccessChange.Revoke(r.name), "Revoked: ${AccessWords.shown(r)}.") }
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
internal fun RulesScreen(core: TunlionCore, onGroups: () -> Unit, openComposer: Boolean = false, now: () -> Long = { System.currentTimeMillis() / 1000 },
    openRule: String? = null) {
    val tl = LocalTl.current
    val data = rememberAccess(core)
    val scope = rememberCoroutineScope()
    var expanded by rememberSaveable { mutableStateOf(openRule) }
    var busy by remember { mutableStateOf(false) }
    var notice by remember { mutableStateOf<String?>(null) }
    var draft by remember { mutableStateOf(if (openComposer) RuleDraft() else null) }
    fun act(change: AccessChange, done: String) {
        if (busy) return
        busy = true
        scope.launch {
            try {
                val o = AccessJson.outcome(core.accessApply(change))
                notice = outcomeLine(o, done)
                if (o is AccessOutcome.Refused) data.refusal = AccessRefusal(o.message, o.rule)
                data.load()
            } catch (cancelled: CancellationException) { throw cancelled
            } catch (_: Exception) { notice = "The change could not finish. Nothing is shown as done." }
            finally { busy = false }
        }
    }
    Column(verticalArrangement = Arrangement.spacedBy(Sp.s16)) {
        Text(AccessWords.SUB, style = TlType.body, color = tl.sub)
        notice?.let { NoticeLine(it) { notice = null } }
        data.refusal?.let { ref ->
            RefusedCard(ref, data.rules, onViewRule = { expanded = it.name }, onAdd = {
                val r = ref.rule?.let { n -> data.rules.firstOrNull { it.name == n } }
                draft = RuleDraft(verb = r?.verb, on = r?.on)
            })
        }
        PrimaryButton("+ ${AccessWords.ADD}", enabled = data.problem == null && data.loaded) { draft = RuleDraft() }
        when {
            !data.loaded -> SecondaryText("Reading the rules…")
            data.problem != null -> SecondaryText(data.problem.orEmpty())
            else -> Column(verticalArrangement = Arrangement.spacedBy(Sp.s8)) {
                SectionLabel("Who can do what · ${data.rules.size} " + if (data.rules.size == 1) "rule" else "rules", Modifier.padding(start = 4.dp))
                Column(Modifier.fillMaxWidth().panel()) {
                    data.rules.forEachIndexed { i, r ->
                        if (i > 0) Hairline()
                        RuleRow(r, data.rules, expanded == r.name, busy, now(), onToggle = { expanded = if (expanded == r.name) null else r.name },
                            onAct = ::act)
                    }
                    if (data.rules.isEmpty()) Text("No rules yet. Devices reach only what you allow one at a time.",
                        style = TlType.small, color = tl.sub, modifier = Modifier.padding(Sp.s16))
                }
                QuietLink("Groups") { onGroups() }
            }
        }
    }
    draft?.let { d ->
        ComposerSheet(core, data, d, now(), onDismiss = { draft = null }, onSaved = { line -> draft = null; notice = line; scope.launch { data.load() } })
    }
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
