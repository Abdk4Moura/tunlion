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

/**
 * The device page's access: its groups as chips (with + group), the effect previewed before saving,
 * and "On this device, others can", each line with the rule it comes from.
 */
@Composable
internal fun DeviceAccessSection(core: TunlionCore, device: String, now: () -> Long = { System.currentTimeMillis() / 1000 },
    onRule: ((String) -> Unit)? = null) {
    val tl = LocalTl.current
    val data = rememberAccess(core)
    val scope = rememberCoroutineScope()
    var change by remember { mutableStateOf<AccessChange?>(null) }
    var picking by remember { mutableStateOf(false) }
    var creating by remember { mutableStateOf(false) }
    var notice by remember { mutableStateOf<String?>(null) }
    if (!data.loaded || data.problem != null) return
    val mine = AccessWords.groupsOf(device, data.groups)
    Column(Modifier.testTag("device-access"), verticalArrangement = Arrangement.spacedBy(Sp.s8)) {
        SectionLabel("Groups", Modifier.padding(start = 4.dp))
        notice?.let { NoticeLine(it) { notice = null } }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(Sp.s8), verticalArrangement = Arrangement.spacedBy(Sp.s8)) {
            mine.forEach { g -> AccessChip(g, onRemove = { change = AccessChange.GroupRemove(g, device) }) }
            if (mine.isEmpty()) AccessChip("@default", enabled = false, spoken = "In @default: no named group")
            AccessChip("+ group") { picking = true }
        }
        val lines = AccessWords.othersCan(device, data.rules)
        SectionLabel(AccessWords.OTHERS, Modifier.padding(start = 4.dp, top = 8.dp))
        if (lines.isEmpty()) SecondaryText("No rule reaches $device now.")
        if (lines.isNotEmpty()) {
            Column(Modifier.fillMaxWidth().panel()) {
                lines.forEachIndexed { i, l ->
                    if (i > 0) Hairline()
                    val open = onRule?.let { f -> Modifier.clickable(onClickLabel = "Show the rule") { f(l.rule) } } ?: Modifier
                    Column(Modifier.fillMaxWidth().then(open).padding(horizontal = Sp.s16, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Row {
                            Text(l.what, style = TlType.body.copy(fontWeight = FontWeight.SemiBold), color = if (l.never) tl.bad else tl.ink,
                                modifier = Modifier.weight(1f))
                            Text(l.who, style = TlType.small, color = tl.sub)
                        }
                        Text("From: ${l.from}", style = TlType.small, color = tl.sub)
                    }
                }
            }
        }
    }
    if (picking) DevicePickSheet("Add $device to a group", data.groups.filter { !it.computed && it.name !in mine }.map { it.name },
        onDismiss = { picking = false }, newGroup = { picking = false; creating = true }, what = "group") { g -> picking = false; change = AccessChange.GroupAdd(g, device) }
    if (creating) CreateGroupSheet(data, onDismiss = { creating = false }, fixedFirst = device) { g, dev -> creating = false; change = AccessChange.GroupAdd(g, dev) }
    change?.let { c ->
        GroupChangeSheet(core, data, c, now(), onDismiss = { change = null }) { line -> change = null; notice = line; scope.launch { data.load() } }
    }
}
