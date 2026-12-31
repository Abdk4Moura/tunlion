package com.tunlion.android

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch

/** Requests waiting for the owner, one card each. Every word on a card that says what is signed is the core's. */
@Composable
internal fun ApprovalsScreen(core: TunlionCore, onChanged: () -> Unit) {
    val tl = LocalTl.current
    var requests by remember { mutableStateOf<List<CorePhoneRequest>?>(null) }
    var line by remember { mutableStateOf<String?>(null) }
    var round by remember { mutableIntStateOf(0) }
    LaunchedEffect(round) { requests = core.phoneRequests() }
    SecondaryText(PhoneStrings.APPROVALS_SUB)
    line?.let { Text(it, style = TlType.body, color = tl.ink, modifier = Modifier.testTag("request-result")) }
    val list = requests ?: return
    if (list.isEmpty()) SecondaryText(PhoneStrings.NOTHING_WAITING)
    list.forEach { r -> key(r.id) { RequestCardView(core, r) { line = it; round++; onChanged() } } }
}

@Composable
private fun RequestCardView(core: TunlionCore, request: CorePhoneRequest, onAnswered: (String) -> Unit) {
    val tl = LocalTl.current
    val scope = rememberCoroutineScope()
    var chosen by rememberSaveable { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val card = requestCard(request, chosen)
    GuardWindowWhileShown(request.id)
    fun answer(button: CardButton) {
        if (busy) return
        busy = true
        scope.launch {
            try {
                val result = core.answerPhoneRequest(request.id, button.approve, card.length.takeIf { button.approve })
                onAnswered(when (result) {
                    is CoreOwnerActionResult.Ok -> result.value
                    is CoreOwnerActionResult.Failed -> result.message
                })
            } finally { busy = false }
        }
    }
    Column(Modifier.fillMaxWidth().panel(Radii.card).padding(18.dp).testTag("request-${request.id}"),
        verticalArrangement = Arrangement.spacedBy(Sp.s8)) {
        SectionLabel(card.label)
        Text(request.title, style = TlType.heading, color = tl.ink, modifier = Modifier.semantics { heading() })
        Text("From ${request.asker} · ${request.askerKind}", style = TlType.small, color = tl.sub)
        card.warning?.let { Text(it, style = TlType.body, color = tl.warnText) }
        if (card.picker.isNotEmpty()) Choices("How long", card.picker.map { it.value to it.label }, card.length) { chosen = it }
        Column(Modifier.fillMaxWidth().soft(Radii.control).padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            SectionLabel(PhoneStrings.SIGNING)
            Text(card.signing, style = TlType.body, color = tl.ink, modifier = Modifier.testTag("request-signing"))
        }
        card.cannot?.let { Text(it, style = TlType.small, color = tl.sub) }
        card.primary?.let { b ->
            PrimaryButton(b.text, busy, enabled = b.enabled, modifier = Modifier.fillMaxWidth().dropObscured()) { answer(b) }
        }
        card.secondary?.let { b ->
            SecondaryButton(b.text, enabled = b.enabled && !busy, modifier = Modifier.fillMaxWidth().dropObscured()) { answer(b) }
        }
    }
}

/** A row of choices, one selected. */
@Composable
internal fun <T> Choices(label: String, options: List<Pair<T, String>>, selected: T?, onPick: (T) -> Unit) {
    val tl = LocalTl.current
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        SectionLabel(label)
        @OptIn(ExperimentalLayoutApi::class)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            options.forEach { (value, words) ->
                val on = value == selected
                Box(Modifier.heightIn(min = 40.dp).then(if (on) Modifier.soft(Radii.control) else Modifier.panel(Radii.control))
                    .clickable(role = Role.RadioButton) { onPick(value) }.semantics { this.selected = on }
                    .padding(horizontal = 12.dp), contentAlignment = Alignment.Center) {
                    Text((if (on) "✓ " else "") + words, style = TlType.small, color = tl.ink)
                }
            }
        }
    }
}

/** How a link to [name] runs now, as "direct (18 ms)"; null when there is no link to read. */
@Composable
private fun linkWords(core: TunlionCore, name: String): String? {
    var words by remember(name) { mutableStateOf<String?>(null) }
    LaunchedEffect(name) {
        val p = if (core.canProbe) core.probe(name) else CoreProbe.NoLink
        words = (p as? CoreProbe.Link)?.let { link ->
            val way = if (link.relayed) "relayed" else if (link.route == "lan") "local network" else "direct"
            way + (link.rttMs?.let { " ($it ms)" } ?: "")
        }
    }
    return words
}

/** The networks other devices share, and the exit node. This phone shares none of its own. */
@Composable
internal fun NetworksScreen(core: TunlionCore, status: CoreStatus, busy: Boolean, onExit: (String?) -> Unit) {
    val tl = LocalTl.current
    val scope = rememberCoroutineScope()
    var networks by remember { mutableStateOf<List<CorePhoneNetwork>?>(null) }
    var line by remember { mutableStateOf<String?>(null) }
    var round by remember { mutableIntStateOf(0) }
    LaunchedEffect(round, status.engineRunning) { networks = core.phoneNetworks() }
    SecondaryText("Networks your other devices share with this phone. This phone never shares its own network.")
    line?.let { Text(it, style = TlType.body, color = tl.ink) }
    networks?.let { list ->
        SectionLabel("Networks you can use")
        if (list.isEmpty()) SecondaryText("No device is sharing a network that this phone can see now.")
        else Column(Modifier.fillMaxWidth().panel()) {
            list.forEachIndexed { i, n ->
                if (i > 0) Hairline()
                val link = linkWords(core, n.router)
                SettingRow(n.cidr, detail = "Through ${n.router}" + (link?.let { " · $it" } ?: ""), trailing = {
                    when (n.state) {
                        CoreNetworkState.IN_USE -> Text("Connected", style = TlType.small, color = tl.ok)
                        CoreNetworkState.GRANTED -> Text("Granted", style = TlType.small, color = tl.sub)
                        CoreNetworkState.ASKED -> Text("Asked", style = TlType.small, color = tl.sub)
                        CoreNetworkState.NOT_GRANTED -> QuietLink("Ask owner") {
                            scope.launch {
                                line = when (val r = core.askNetwork(n.routerKey, n.cidr)) {
                                    is CoreOwnerActionResult.Ok -> r.value
                                    is CoreOwnerActionResult.Failed -> r.message
                                }
                                round++
                            }
                        }
                    }
                })
            }
        }
    }
    SectionLabel("Exit node")
    Column(Modifier.fillMaxWidth().panel().padding(16.dp).testTag("exit-card"), verticalArrangement = Arrangement.spacedBy(Sp.s8)) {
        val current = status.vpnExitNode
        if (current != null) {
            Text("Internet traffic goes out through $current.", style = TlType.body, color = tl.ink)
            status.vpnExitNodeRefusal?.let { Text("Not in use, $it", style = TlType.small, color = tl.warnText) }
            SecondaryButton("Turn off", enabled = !busy) { onExit(null) }
        } else {
            Text("Off. Internet traffic leaves from this phone.", style = TlType.body, color = tl.ink)
            status.vpnExitNodes.forEach { name -> SecondaryButton("Use $name", enabled = !busy) { onExit(name) } }
        }
    }
}

/** A router: what it shares, who may use each, and who sends all traffic through it. */
@Composable
internal fun RouterScreen(core: TunlionCore, routerKey: String, ownerReady: Boolean, onGrant: () -> Unit) {
    val tl = LocalTl.current
    var page by remember(routerKey) { mutableStateOf<CoreRouterPage?>(null) }
    var revoke by remember { mutableStateOf<CoreOwnerActionRequest?>(null) }
    var round by remember { mutableIntStateOf(0) }
    LaunchedEffect(routerKey, round) { page = core.routerPage(routerKey) }
    val p = page ?: return
    revoke?.let { request -> OwnerActionSheet(core, request) { revoke = null; round++ } }
    Text(p.name, style = TlType.display, color = tl.ink, modifier = Modifier.semantics { heading() })
    linkWords(core, p.name)?.let { SecondaryText("online · $it") }
    @Composable
    fun Users(users: List<CoreRouterUser>, none: String) {
        if (users.isEmpty()) Text(none, style = TlType.small, color = tl.sub, modifier = Modifier.padding(16.dp))
        users.forEach { user ->
            SettingRow(user.who, trailing = {
                if (ownerReady) QuietLink("Revoke", Modifier.testTag("revoke-${user.grantId}")) {
                    revoke = CoreOwnerActionRequest(CoreOwnerActionKind.REVOKE, routerKey, grant = user.grantId)
                }
            })
        }
    }
    SectionLabel("Networks on ${p.name}")
    if (p.networks.isEmpty()) SecondaryText("None seen now.")
    p.networks.forEach { network ->
        Column(Modifier.fillMaxWidth().panel()) {
            Text(network.cidr, style = TlType.mono, color = tl.ink, modifier = Modifier.padding(start = 16.dp, top = 14.dp))
            Users(network.users, "Not shared")
        }
    }
    SectionLabel("Exit node users")
    Column(Modifier.fillMaxWidth().panel()) { Users(p.exitUsers, "Nobody") }
    if (ownerReady) PrimaryButton("Grant access", enabled = p.choices.isNotEmpty()) { onGrant() }
    else SecondaryText("This phone holds no owner key, so it can't change who may use these.")
}

/**
 * Grant one of a router's networks, or the router as exit node, to a device. "What will happen" is the
 * core's screen for that grant; an exit node's highlighted button keeps it off.
 */
@Composable
internal fun GrantScreen(core: TunlionCore, routerKey: String, devices: List<CoreDevice>, onDone: () -> Unit) {
    val tl = LocalTl.current
    val scope = rememberCoroutineScope()
    var page by remember(routerKey) { mutableStateOf<CoreRouterPage?>(null) }
    LaunchedEffect(routerKey) { page = core.routerPage(routerKey) }
    val p = page ?: return
    val others = devices.filter { it.deviceKey != null && it.deviceKey != routerKey }
    var who by rememberSaveable { mutableStateOf<String?>(null) }
    var verb by rememberSaveable { mutableStateOf<String?>(null) }
    val grantee = who ?: others.firstOrNull()?.deviceKey
    val choice = p.choices.firstOrNull { it.verb == verb } ?: p.choices.firstOrNull()
    if (grantee == null || choice == null) { SecondaryText("There is nothing to grant here now."); return }
    val request = CoreOwnerActionRequest(CoreOwnerActionKind.GRANT, routerKey, verb = choice.verb, granteeKey = grantee)
    var screen by remember(request) { mutableStateOf<CoreOwnerActionResult<CoreOwnerActionScreen>?>(null) }
    var done by remember(request) { mutableStateOf<List<String>?>(null) }
    var busy by remember { mutableStateOf(false) }
    LaunchedEffect(request) { screen = core.ownerActionBegin(request) }
    GuardWindowWhileShown(routerKey)
    Choices("Device", others.map { it.deviceKey!! to it.name }, grantee) { who = it }
    Choices("Access", p.choices.map { it.verb to it.label }, choice.verb) { verb = it }
    done?.let { lines ->
        lines.forEach { Text(it, style = TlType.body, color = tl.ink) }
        PrimaryButton("Done") { onDone() }
        return
    }
    val s = screen ?: return
    Column(Modifier.fillMaxWidth().soft().padding(16.dp).testTag("grant-preview"), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        SectionLabel("What will happen")
        when (s) {
            is CoreOwnerActionResult.Ok -> s.value.lines.forEach { Text(it, style = TlType.body, color = tl.ink) }
            is CoreOwnerActionResult.Failed -> Text(s.message, style = TlType.body, color = tl.ink)
        }
    }
    if (s !is CoreOwnerActionResult.Ok) return
    fun confirm() {
        if (busy) return
        busy = true
        scope.launch {
            try {
                done = when (val r = core.ownerActionAnswer(request, emptyList(), true)) {
                    is CoreOwnerActionResult.Ok -> r.value
                    is CoreOwnerActionResult.Failed -> listOf(r.message)
                }
            } finally { busy = false }
        }
    }
    if (choice.exit) {
        PrimaryButton(PhoneStrings.KEEP_OFF, enabled = !busy) { onDone() }
        SecondaryButton(PhoneStrings.CONFIRM, enabled = !busy, modifier = Modifier.fillMaxWidth().dropObscured()) { confirm() }
    } else {
        PrimaryButton(PhoneStrings.CONFIRM, busy, modifier = Modifier.fillMaxWidth().dropObscured()) { confirm() }
        QuietLink("Cancel", Modifier.fillMaxWidth()) { onDone() }
    }
}
