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
        demo("build-01", true, "direct", CoreRelationship.FLEET, send = CoreAccessState.AVAILABLE),
        demo("nas", true, "relayed", CoreRelationship.FLEET, send = CoreAccessState.AVAILABLE),
        demo("old-desktop", false, null, CoreRelationship.FLEET, send = CoreAccessState.UNKNOWN),
        demo("jane-laptop", true, "direct", CoreRelationship.PAIRED, send = CoreAccessState.PENDING),
        demo("ci-runner-7", null, null, CoreRelationship.TEMPORARY, send = CoreAccessState.BLOCKED, expiry = "ends today at 18:00"),
    )
    private var running = true
    override fun status() = CoreStatus(statusLoaded = true, identityLoaded = true, deviceName = "Pixel 6a",
        fingerprint = "demo", engineRunning = running, engineLinked = true, devices = devices)
    override suspend fun refresh() = status()
    private fun no() = CoreResult.Failure(CoreErrorKind.FEATURE_NOT_LINKED, "Demo mode: nothing is sent or changed.")
    override suspend fun prepareIdentity(): String = throw IllegalStateException("demo")
    override suspend fun confirmIdentity(phrase: String): CoreResult = no()
    override fun discardIdentity() = Unit
    override suspend fun start(): CoreResult { running = true; return CoreResult.Success }
    override suspend fun stop(): CoreResult { running = false; return CoreResult.Success }
    override suspend fun joinCode(code: String, remember: Boolean): CoreResult = no()
    override suspend fun receiveCode(code: String): CoreResult = no()
    override suspend fun previewInvitation(bytes: ByteArray): InvitationPreviewResult = InvitationPreviewResult.Failed(no())
    override suspend fun joinInvitation(bytes: ByteArray, name: String): CoreJoinOutcome = CoreJoinOutcome.Failed(no())
    override suspend fun answerOwner(devicePub: String, yes: Boolean): CoreOwnerAnswer = CoreOwnerAnswer.Failed(no())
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

    private fun demo(name: String, online: Boolean?, route: String?, rel: CoreRelationship,
        send: CoreAccessState, expiry: String? = null) = CoreDevice(
        id = "demo-$name", name = name, online = online, route = route,
        plainLine = "Sample device for the design demo.", canSendFiles = send == CoreAccessState.AVAILABLE,
        canOpenShell = false, relationship = rel, expiry = expiry,
        actions = listOf(CoreAction(CoreActionKind.SEND, send, "Sample state"),
            CoreAction(CoreActionKind.RECEIVE_INBOX, CoreAccessState.AVAILABLE, "Sample state")))
}
