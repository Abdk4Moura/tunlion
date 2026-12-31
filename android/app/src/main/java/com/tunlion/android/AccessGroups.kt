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

/** The Groups screen: each named group, @default and @all; members, rules naming it, Add and Remove. */
@Composable
internal fun GroupsScreen(core: TunlionCore, start: String? = null, now: (() -> Long)? = null,
    onDevice: ((String) -> Unit)? = null) {
    val tl = LocalTl.current
    val data = rememberAccess(core)
    var picked by rememberSaveable { mutableStateOf(start) }
    var creating by remember { mutableStateOf(false) }
    var change by remember { mutableStateOf<AccessChange?>(null) }
    var adding by remember { mutableStateOf(false) }
    var notice by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    Column(verticalArrangement = Arrangement.spacedBy(Sp.s16)) {
        Text("Edit group membership and see what changes before saving. Computed sets like @default update automatically.",
            style = TlType.body, color = tl.sub)
        notice?.let { NoticeLine(it) { notice = null } }
        when {
            !data.loaded -> SecondaryText("Reading the groups…")
            data.problem != null -> SecondaryText(data.problem.orEmpty())
            else -> {
                val name = picked ?: data.groups.firstOrNull()?.name
                FlowRow(horizontalArrangement = Arrangement.spacedBy(Sp.s8), verticalArrangement = Arrangement.spacedBy(Sp.s8)) {
                    data.groups.forEach { g -> AccessChip(g.name, selected = g.name == name) { picked = g.name } }
                    AccessChip("+ Create a group") { creating = true }
                }
                data.groups.firstOrNull { it.name == name }?.let { g -> GroupView(g, data, now?.invoke() ?: data.now, onDevice, onAdd = { adding = true },
                    onRemove = { dev -> change = AccessChange.GroupRemove(g.name, dev) }) }
            }
        }
    }
    val group = data.groups.firstOrNull { it.name == (picked ?: data.groups.firstOrNull()?.name) }
    if (adding && group != null) DevicePickSheet("Add a device to ${group.name}", data.deviceNames() - group.members.toSet(),
        onDismiss = { adding = false }) { dev -> adding = false; change = AccessChange.GroupAdd(group.name, dev) }
    if (creating) CreateGroupSheet(data, onDismiss = { creating = false }) { g, dev -> creating = false; picked = g; change = AccessChange.GroupAdd(g, dev) }
    change?.let { c ->
        GroupChangeSheet(core, data, c, now?.invoke() ?: data.now, onDismiss = { change = null }) { line ->
            change = null; notice = line; scope.launch { data.load() }
        }
    }
}

@Composable
private fun GroupView(g: AccessGroup, data: AccessData, now: Long?, onDevice: ((String) -> Unit)?, onAdd: () -> Unit, onRemove: (String) -> Unit) {
    val tl = LocalTl.current
    Column(Modifier.fillMaxWidth().testTag("group:${g.name}"), verticalArrangement = Arrangement.spacedBy(Sp.s8)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Sp.s8)) {
            Text(g.name, style = TlType.title, color = tl.ink, modifier = Modifier.semantics { heading() })
            if (g.computed) Text("read-only", style = TlType.small, color = tl.sub,
                modifier = Modifier.border(1.dp, tl.rule, androidx.compose.foundation.shape.RoundedCornerShape(4.dp)).padding(horizontal = 6.dp, vertical = 1.dp))
        }
        Text(AccessWords.computedLine(g.name) ?: AccessWords.NAMED_LINE, style = TlType.small, color = tl.sub)
        Row(verticalAlignment = Alignment.CenterVertically) {
            SectionLabel("Members · ${g.members.size}", Modifier.weight(1f).padding(start = 4.dp))
            if (!g.computed) QuietLink("+ Add device") { onAdd() }
        }
        Column(Modifier.fillMaxWidth().panel()) {
            g.members.forEachIndexed { i, m ->
                if (i > 0) Hairline()
                Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).padding(start = Sp.s16), verticalAlignment = Alignment.CenterVertically) {
                    val open = onDevice?.let { f -> Modifier.clickable(onClickLabel = "Open $m") { f(m) } } ?: Modifier
                    Text(m, style = TlType.body, color = tl.ink, modifier = Modifier.weight(1f).then(open).padding(vertical = 12.dp))
                    if (!g.computed) QuietLink("Remove") { onRemove(m) }
                }
            }
            if (g.members.isEmpty()) Text("No device is in it now.", style = TlType.small, color = tl.sub, modifier = Modifier.padding(Sp.s16))
        }
        val naming = data.rules.filter { it.name in g.rules || (g.rules.isEmpty() && (it.who.shown == g.name || it.on.shown == g.name)) }
        SectionLabel("Rules naming this group", Modifier.padding(start = 4.dp, top = 8.dp))
        Column(Modifier.fillMaxWidth().panel()) {
            naming.forEachIndexed { i, r ->
                if (i > 0) Hairline()
                Row(Modifier.fillMaxWidth().padding(horizontal = Sp.s16, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.weight(1f)) { RuleSentence(r) }
                    Text(if (r.never) "" else AccessWords.counts(r), style = TlType.mono, color = tl.sub)
                }
            }
            if (naming.isEmpty()) Text("No rule names it.", style = TlType.small, color = tl.sub, modifier = Modifier.padding(Sp.s16))
        }
    }
}

@Composable
internal fun DevicePickSheet(title: String, devices: List<String>, onDismiss: () -> Unit, newGroup: (() -> Unit)? = null, what: String = "device", onPick: (String) -> Unit) {
    val tl = LocalTl.current
    TlSheet("pick-$what", onDismiss) {
        Text(title, style = TlType.title, color = tl.ink, modifier = Modifier.padding(Sp.s16).semantics { heading() })
        Column(Modifier.weight(1f, fill = false)) {
            // The empty value is "New group…": a name, then the same preview.
            val choices = devices.map { Pick(it, it) } + listOfNotNull(newGroup?.let { Pick("New group…", "") })
            PickList(what, choices, false, emptyList()) { d, _ ->
                when { d == "" -> newGroup?.invoke(); d != null -> onPick(d) }
            }
        }
    }
}

/** Create a group: a name and its first device (groups are made on first use). */
@Composable
internal fun CreateGroupSheet(data: AccessData, onDismiss: () -> Unit, fixedFirst: String? = null, onNext: (String, String) -> Unit) {
    val tl = LocalTl.current
    var name by rememberSaveable { mutableStateOf("") }
    var first by remember { mutableStateOf(fixedFirst) }
    val problem = AccessWords.groupNameProblem(name.trim(), data.groups.map { it.name })
    TlSheet("new-group", onDismiss, tall = true) {
        Text("Create a group", style = TlType.title, color = tl.ink, modifier = Modifier.padding(Sp.s16).semantics { heading() })
        Column(Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(horizontal = Sp.s16), verticalArrangement = Arrangement.spacedBy(Sp.s12)) {
            TlField(name, { name = it.take(40) }, "Group name", error = if (name.isNotEmpty()) problem else null, placeholder = "laptops")
            if (fixedFirst != null) SecondaryText("A group is made when its first device goes in: $fixedFirst.")
            else SecondaryText("A group is made when its first device goes in. Pick that device.")
            if (fixedFirst == null) Column(Modifier.fillMaxWidth().panel()) {
                data.deviceNames().forEachIndexed { i, dev ->
                    if (i > 0) Hairline()
                    Row(Modifier.fillMaxWidth().clickable(role = Role.RadioButton) { first = dev }
                        .semantics { if (first == dev) stateDescription = "Selected" }
                        .padding(horizontal = Sp.s16, vertical = 13.dp)) {
                        Text(dev, style = TlType.body.copy(fontWeight = if (first == dev) FontWeight.SemiBold else FontWeight.Normal),
                            color = tl.ink, modifier = Modifier.weight(1f))
                        if (first == dev) Text("first member", style = TlType.small, color = tl.accText)
                    }
                }
            }
            PrimaryButton("Preview", enabled = problem == null && first != null) { onNext(name.trim(), first!!) }
            Spacer(Modifier.height(Sp.s16))
        }
    }
}

/** A membership change: its preview first, then Save with fingerprint. */
@Composable
internal fun GroupChangeSheet(core: TunlionCore, data: AccessData, change: AccessChange, now: Long?,
    onDismiss: () -> Unit, onSaved: (String) -> Unit) {
    val tl = LocalTl.current
    val scope = rememberCoroutineScope()
    var line by remember { mutableStateOf<String?>(null) }
    var saving by remember { mutableStateOf(false) }
    var problem by remember { mutableStateOf<String?>(null) }
    val (add, group, device) = when (change) {
        is AccessChange.GroupAdd -> Triple(true, change.group, change.device)
        is AccessChange.GroupRemove -> Triple(false, change.group, change.device)
        else -> Triple(true, "", "")
    }
    LaunchedEffect(change) {
        try { line = AccessWords.groupEffect(add, group, AccessJson.preview(core.accessPreview(change)), data.rules, now,
            device = device, current = AccessWords.groupsOf(device, data.groups)) }
        catch (cancelled: CancellationException) { throw cancelled
        } catch (e: AccessJson.Failure) { problem = e.message
        } catch (_: Exception) { problem = "The preview did not come back." }
    }
    TlSheet("group-change", { if (!saving) onDismiss() }) {
        Column(Modifier.padding(Sp.s16), verticalArrangement = Arrangement.spacedBy(Sp.s12)) {
            Text(if (add) "Add $device to $group" else "Remove $device from $group", style = TlType.title, color = tl.ink,
                modifier = Modifier.semantics { heading() })
            Column(Modifier.fillMaxWidth().soft(Radii.card).padding(Sp.s16).testTag("group-preview"), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                SectionLabel(AccessWords.PREVIEW)
                Text(problem ?: line ?: "Working out the effect…", style = TlType.body, color = tl.ink)
            }
            if (saving) SigningLine()
            Row(horizontalArrangement = Arrangement.spacedBy(Sp.s12)) {
                SecondaryButton("Cancel", enabled = !saving, modifier = Modifier.weight(1f)) { onDismiss() }
                PrimaryButton(AccessWords.SAVE, saving, enabled = line != null, modifier = Modifier.weight(1f)) {
                    saving = true
                    scope.launch {
                        try {
                            when (val o = AccessJson.outcome(core.accessApply(change))) {
                                AccessOutcome.Done -> onSaved(if (add) "$device is in $group." else "$device left $group.")
                                is AccessOutcome.Queued -> onSaved(outcomeLine(o, ""))
                                is AccessOutcome.Refused -> problem = o.message
                            }
                        } catch (cancelled: CancellationException) { throw cancelled
                        } catch (_: Exception) { problem = "The change could not finish. Nothing changed."
                        } finally { saving = false }
                    }
                }
            }
        }
    }
}
