package com.tunlion.android

import android.net.Uri

/**
 * Design-loop demo, debug builds only (this source set is not in a release
 * build). A fixed sample mesh so every row state can be seen without an
 * identity. Started with `am start --ez tl.demo true`; it changes nothing on
 * disk and talks to no one.
 */
class DemoCore : TunlionCore {
    private val devices = listOf(
        demo("laptop", true, "lan", CoreRelationship.FLEET, send = CoreAccessState.AVAILABLE),
        demo("build-1", true, "direct", CoreRelationship.FLEET, send = CoreAccessState.AVAILABLE),
        demo("nas", true, "relayed", CoreRelationship.FLEET, send = CoreAccessState.AVAILABLE),
        demo("old-desktop", false, null, CoreRelationship.FLEET, send = CoreAccessState.UNKNOWN,
            link = LinkState.Offline("3 days ago"), frozen = true),
        demo("jane-laptop", true, "direct", CoreRelationship.PAIRED, send = CoreAccessState.PENDING),
        demo("ci-runner-7", null, null, CoreRelationship.TEMPORARY, send = CoreAccessState.BLOCKED, expiry = "ends today at 18:00"),
    )
    private var running = true
    private var exit: String? = "build-1"
    override suspend fun setExitNode(choice: String): CoreResult { exit = choice.takeUnless { it == "none" }?.let { if (it == "granted") "build-1" else it }; return CoreResult.Success }
    private val demoAsks = DemoAsks()
    override suspend fun ownerAsks(utcOffsetMinutes: Int): CoreOwnerAsks? = demoAsks.asks()
    override suspend fun ownerAskGeneration(): Long = demoAsks.generation()
    override suspend fun markOwnerAskShown(askId: String) = demoAsks.markShown(askId)
    override suspend fun answerOwnerAsk(askId: String, number: Int, accept: Boolean) = demoAsks.answer(askId, number, accept)
    override suspend fun ownerAskHistory(utcOffsetMinutes: Int) = demoAsks.history()
    override suspend fun ownerFreezeDevice(deviceKey: String): String? = demoAsks.freeze(deviceKey)
    override fun status() = CoreStatus(statusLoaded = true, identityLoaded = true, deviceName = "Pixel 6a",
        fingerprint = "demo", engineRunning = running, engineLinked = true, devices = devices,
        vpnExitNode = exit, vpnExitNodes = listOf("build-1", "nas"),
        vpnExitRows = listOf(CoreExitRow("granted", "Use the granted exit node"), CoreExitRow("build-1", "build-1"),
            CoreExitRow("nas", "nas"), CoreExitRow("none", "Off")),
        vpnExitPicked = if (exit == null) "none" else "granted")
    override suspend fun refresh() = status()
    private fun no() = CoreResult.Failure(CoreErrorKind.FEATURE_NOT_LINKED, "Demo mode: nothing is sent or changed.")
    override suspend fun prepareIdentity(): String = throw IllegalStateException("demo")
    override suspend fun confirmIdentity(phrase: String, name: String): CoreResult = no()
    override fun discardIdentity() = Unit
    override suspend fun start(): CoreResult { running = true; return CoreResult.Success }
    override suspend fun stop(): CoreResult { running = false; return CoreResult.Success }
    override suspend fun joinCode(code: String, name: String): CoreJoinOutcome = CoreJoinOutcome.Failed(no())
    override suspend fun receiveCode(code: String): CoreResult = no()
    override suspend fun previewInvitation(bytes: ByteArray): InvitationPreviewResult = InvitationPreviewResult.Failed(no())
    override suspend fun joinInvitation(bytes: ByteArray, name: String): CoreJoinOutcome = CoreJoinOutcome.Failed(no())
    override suspend fun devicePolicy(name: String): CoreDevicePolicyResult {
        val d = devices.firstOrNull { it.name == name } ?: return CoreDevicePolicyResult.Failed(no())
        return CoreDevicePolicyResult.Loaded(CoreDevicePolicy(d.name, null, d.relationship, null, d.revoked,
            CoreEnrollment(CoreEnrollmentKind.PAIRED, emptyList(), null), CoreDelivery(CoreDeliveryKind.NOT_TRACKED, null),
            d.actions.map { CoreActionPolicy(it.kind, it.state, CorePolicySource.RECORD, it.reason) }))
    }
    override suspend fun forgetDevice(name: String): CoreRemovalResult = CoreRemovalResult.Failed(no())
    override suspend fun cutOffDevice(name: String): CoreRemovalResult = CoreRemovalResult.Failed(no())
    override suspend fun restoreDevice(name: String): CoreRemovalResult = CoreRemovalResult.Failed(no())
    override suspend fun grantCapability(device: String, action: CoreActionKind): CoreCapabilityResult = CoreCapabilityResult.Failed(no())
    override suspend fun revokeCapability(device: String, action: CoreActionKind): CoreCapabilityResult = CoreCapabilityResult.Failed(no())
    override suspend fun sendFiles(deviceId: String?, files: List<Uri>, onCode: (String) -> Unit): CoreResult = no()

    override val canProbe: Boolean get() = true
    override val canInvite: Boolean get() = true
    override suspend fun invite(kind: CoreInviteKind, lengthSecs: Long): CoreInviteResult =
        CoreInviteResult.Made(CoreInvite("4729-bright-otter", "tunlion-demo:4729-bright-otter", System.currentTimeMillis() / 1000 + 600))
    override suspend fun waitInvite(): CoreInviteEnd {
        kotlinx.coroutines.delay(25_000)
        return CoreInviteEnd.Joined(demo("work-laptop", true, "direct", CoreRelationship.FLEET, send = CoreAccessState.AVAILABLE))
    }
    private val probes = mutableMapOf<String, Int>()
    /** relay for a few looks, then the path goes direct: what `reach --until-direct` usually shows. */
    override suspend fun probe(name: String): CoreProbe {
        val d = devices.firstOrNull { it.name == name } ?: return CoreProbe.NoLink
        if (d.online != true) return CoreProbe.NoLink
        val n = probes.merge(name, 1, Int::plus)!!
        kotlinx.coroutines.delay(350)
        return if (d.route == "relayed" && n <= 4) CoreProbe.Link(true, "relay", 84L + (n * 7) % 30)
            else CoreProbe.Link(false, if (d.route == "lan") "lan" else "direct", if (d.route == "lan") 3L else 14L + n % 5)
    }
    override suspend fun deviceFacts(name: String): CoreDeviceFacts? {
        val i = devices.indexOfFirst { it.name == name }.takeIf { it >= 0 } ?: return null
        return CoreDeviceFacts(meshIpv4 = "10.77.0.${10 + i}", meshIpv6 = "fd7a:5e1f:9c00::${(10 + i).toString(16)}",
            meshName = "$name.demo-mesh", os = listOf("macOS 15", "Ubuntu 24.04", "Linux (NAS)", "Windows 11", "macOS 14", "Linux")[i],
            lastSeen = if (devices[i].online == true) null else System.currentTimeMillis() / 1000 - 3 * 86_400,
            deviceKeyShort = "a3f9 1c2e", deviceKeyFull = "a3f91c2e" + "0".repeat(56))
    }

    private fun keyOf(name: String) = name.toByteArray().joinToString("") { "%02x".format(it) }.padEnd(64, '0')
    private fun demo(name: String, online: Boolean?, route: String?, rel: CoreRelationship,
        send: CoreAccessState, expiry: String? = null, link: LinkState? = null, frozen: Boolean = false) = CoreDevice(
        id = "demo-$name", name = name, online = online, route = route,
        plainLine = "Sample device for the design demo.", canSendFiles = send == CoreAccessState.AVAILABLE,
        canOpenShell = false, relationship = rel, expiry = expiry, revoked = frozen,
        deviceKey = name.toByteArray().joinToString("") { "%02x".format(it) }.padEnd(64, '0'),
        link = link ?: linkFromPresence(online, route, null),
        actions = listOf(CoreAction(CoreActionKind.SEND, send, "Sample state"),
            CoreAction(CoreActionKind.RECEIVE_INBOX, CoreAccessState.AVAILABLE, "Sample state")))
    // Settings > Owner keys: the chip key's first screen. Setting up makes a
    // real Keystore key and checks its attestation; the core adds nothing.
    // The demo phone is an owner phone, so the device page shows the owner's actions.
    override suspend fun ownerKey(): CoreOwnerKeyState = CoreOwnerKeyState.READY
    override suspend fun ownerActionsFor(deviceKey: String): Set<CoreOwnerActionKind> =
        if (devices.any { it.deviceKey == deviceKey && it.revoked }) setOf(CoreOwnerActionKind.UNFREEZE, CoreOwnerActionKind.REMOVE)
        else setOf(CoreOwnerActionKind.RENAME, CoreOwnerActionKind.FREEZE, CoreOwnerActionKind.REMOVE)

    override suspend fun ownerGrants(): List<CoreOwnerGrant> = listOf(
        CoreOwnerGrant("a1", "Let laptop open a shell on nas, until revoked", keyOf("nas"), true),
        CoreOwnerGrant("a2", "Let build-1 send files to nas, until Fri 15 Jan", keyOf("nas"), true))
    override suspend fun ownerActionBegin(request: CoreOwnerActionRequest): CoreOwnerActionResult<CoreOwnerActionScreen> =
        if (request.kind == CoreOwnerActionKind.GRANT && request.verb?.startsWith("route:") == true)
            net.grantScreen(devices.firstOrNull { it.deviceKey == request.granteeKey }?.name ?: "this device", request.verb)
        else CoreOwnerActionResult.Ok(CoreOwnerActionScreen("Demo: ${request.kind.name.lowercase()} a device", listOf("Nothing is changed in the demo."),
            emptyList(), "Go on?", false))
    override suspend fun ownerActionAnswer(request: CoreOwnerActionRequest, keep: List<String>, consent: Boolean): CoreOwnerActionResult<List<String>> =
        CoreOwnerActionResult.Ok(listOf("Demo: done."))
    override suspend fun enrolOwnerKey(publicKey: ByteArray, words: String): CoreResult = no()

    private val net = DemoNet(::keyOf)
    override suspend fun phoneRequests() = net.requests
    override suspend fun answerPhoneRequest(id: String, approve: Boolean, length: String?) = net.answer(id, approve)
    override suspend fun askNetwork(routerKey: String, cidr: String) = net.ask(routerKey, cidr)
    override suspend fun phoneNetworks() = net.networks
    override suspend fun routerPage(routerKey: String) = net.page(routerKey)

    private val access = DemoAccess()
    override suspend fun accessRules(): String = access.rules()
    override suspend fun accessGroups(): String = access.groups()
    override suspend fun accessPreview(change: AccessChange): String = access.preview(change)
    override suspend fun accessApply(change: AccessChange): String = access.apply(change)
    override suspend fun accessLastRefusal(): String? = access.lastRefusal()
}
