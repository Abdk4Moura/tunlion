package com.tunlion.android

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import androidx.core.content.ContextCompat
import java.io.File
import java.util.UUID
import kotlin.coroutines.resume
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.sync.Mutex
import uniffi.tunlion_core.ActionKind as NativeActionKind
import uniffi.tunlion_core.CapabilityReceipt as NativeCapabilityReceipt
import uniffi.tunlion_core.CoreException
import uniffi.tunlion_core.CoreSession
import uniffi.tunlion_core.DeviceAccess as NativeDeviceAccess
import uniffi.tunlion_core.DevicePolicy as NativeDevicePolicy
import uniffi.tunlion_core.EngineState as NativeEngineState
import uniffi.tunlion_core.EnrollmentRelationship as NativeEnrollmentRelationship
import uniffi.tunlion_core.EnrollmentSupport as NativeEnrollmentSupport
import uniffi.tunlion_core.LinkProbe as NativeLinkProbe
import uniffi.tunlion_core.OwnerAskCard as NativeOwnerAskCard
import uniffi.tunlion_core.OwnerAskResult as NativeOwnerAskResult
import uniffi.tunlion_core.OwnerAskState as NativeOwnerAskState
import uniffi.tunlion_core.OwnerKeyState as NativeOwnerKeyState
import uniffi.tunlion_core.PendingIdentity
import uniffi.tunlion_core.RemovalReceipt as NativeRemovalReceipt

/** Android resource adapter only. No subprocess, enrollment policy or key parsing. */
class NativeTunlionCore private constructor(private val context: Context) : TunlionCore {
    companion object {
        @Volatile private var instance: NativeTunlionCore? = null
        fun get(context: Context): NativeTunlionCore = instance ?: synchronized(this) {
            instance ?: NativeTunlionCore(context.applicationContext).also { instance = it }
        }
    }

    // Keep the preview's existing identity directory. Never migrate or replace keys.
    private val root = File(context.filesDir, "tunlion")
    private val config = if (File(root, "access").exists() || File(root, "identity/device-cert.json").exists()) root else File(root, "state")
    private val inbox = File(config, "inbox").apply { mkdirs() }
    private val session by lazy { CoreSession.open(config.absolutePath).also { it.setOwnerSigner(ChipSigner()) } }
    private val worker = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val transfer = Mutex()
    private var pending: PendingIdentity? = null
    @Volatile private var publicationError: String? = null
    @Volatile private var lastSend: CoreSendReport? = null
    @Volatile private var cached = CoreStatus()
    override fun status() = cached

    internal fun receivedFiles() = ReceivedFiles(context, config, inbox)
    internal suspend fun publishInbox(): List<String> {
        val published = try {
            receivedFiles().publish().also { publicationError = null }
        } catch (error: Exception) {
            publicationError = "A received file remains in the private inbox. Check free space and receiving-folder access, then reopen Files to retry."
            throw java.io.IOException("Could not publish verified inbox files", error)
        }
        if (published.isNotEmpty() && androidx.core.app.NotificationManagerCompat.from(context).areNotificationsEnabled()) {
            val manager = context.getSystemService(android.app.NotificationManager::class.java)
            manager.createNotificationChannel(android.app.NotificationChannel("received", "Received files", android.app.NotificationManager.IMPORTANCE_DEFAULT))
            val open = android.app.PendingIntent.getActivity(context, 0, Intent(context, MainActivity::class.java),
                android.app.PendingIntent.FLAG_IMMUTABLE or android.app.PendingIntent.FLAG_UPDATE_CURRENT)
            manager.notify(1002, androidx.core.app.NotificationCompat.Builder(context, "received")
                .setSmallIcon(R.drawable.ic_tunlion).setContentTitle("Files received and verified")
                .setContentText(published.joinToString()).setContentIntent(open).setAutoCancel(true).build())
        }
        return published
    }

    override suspend fun refresh(): CoreStatus = withContext(Dispatchers.IO) {
        val snapshot = session.status()
        val devices = session.devices().map(::coreDevice)
        val counts = session.deviceCounts()
        val vpn = try { session.vpnPlan() } catch (_: CoreException) { null }
        // The typed status is the only source for whether invitations are
        // linked. The binding exposing preview/join is not a claim that this
        // build enables enrollment, and a hardcoded true would be a guess.
        val enrollment = session.enrollmentStatus()
        val history = receivedFiles()
        try { publishInbox() } catch (_: java.io.IOException) { /* The publication error is included in this snapshot. */ }
        cached = CoreStatus(statusLoaded = true,
            // A joined phone has no owner fingerprint and, right after joining, no devices:
            // the core's membership says it is set up.
            identityLoaded = identityLoadedFrom(snapshot.fingerprint, membership(snapshot.membership), devices.isNotEmpty()),
            membership = membership(snapshot.membership),
            // The name the owner signed for this phone, or the one it was given: the core's, never the model.
            deviceName = session.deviceName(),
            devicesTotal = counts.total.toInt(), devicesOnline = counts.online?.toInt(),
            fingerprint = snapshot.fingerprint, engineLinked = true,
            engineRunning = EngineState.phase.value == EnginePhase.AVAILABLE && snapshot.engine == NativeEngineState.RUNNING,
            engineError = EngineState.error ?: publicationError,
            devices = devices, lastSend = lastSend,
            enrollmentSupported = enrollment.state == NativeEnrollmentSupport.SUPPORTED,
            enrollmentReason = enrollment.reason,
            // CoreSession has no spoken-code enrollment surface.
            // Code redemption is linked in this build (Core::redeem_join_code);
            // the typed failure, when there is one, says so on screen.
            codeEnrollmentSupported = true,
            vpnExitNode = vpn?.exitNode,
            vpnExitNodes = vpn?.exitNodes ?: emptyList(),
            vpnExitRows = vpn?.exitRows?.map { CoreExitRow(it.value, it.label) } ?: emptyList(),
            vpnExitPicked = vpn?.exitPicked.orEmpty(),
            vpnExitNodeRefusal = vpn?.exitNodeRefusal,
            vpnExitRefused = vpn?.exitRefused?.map { CoreExitRefusal(it.name, it.reason) } ?: emptyList(),
            transfers = history.records().takeLast(20).reversed().map {
                CoreTransfer(it.optString("file"), it.optString("direction") == "in", it.optBoolean("ok"), history.saved(it))
            })
        cached
    }

    private fun membership(m: uniffi.tunlion_core.Membership) = when (m) {
        uniffi.tunlion_core.Membership.NONE -> CoreMembership.NONE
        uniffi.tunlion_core.Membership.JOINED -> CoreMembership.JOINED
        uniffi.tunlion_core.Membership.MEMBER -> CoreMembership.MEMBER
    }

    override suspend fun prepareIdentity(): String = withContext(Dispatchers.IO) {
        check(pending == null) { "Setup is already open" }
        session.beginIdentity().also { pending = it }.phrase()
    }

    override suspend fun confirmIdentity(phrase: String, name: String): CoreResult = guarded {
        withContext(Dispatchers.IO) {
            val draft = pending ?: return@withContext CoreResult.Failure(CoreErrorKind.INVALID_INPUT, "Open identity setup again.")
            session.commitIdentity(draft, phrase)
            // The core checks and records the name; its refusal text is the answer.
            session.setDeviceName(name)
            discardIdentity()
            CoreResult.Success
        }
    }

    /**
     * The name this phone goes by when the person gives none: the one it was given, else the core's servable
     * name from the platform's word for it (PhoneName.hint: the owner-set device name, else the model).
     */
    override suspend fun suggestDeviceName(): String = withContext(Dispatchers.IO) {
        session.deviceName()?.takeIf { it.isNotBlank() } ?: session.suggestDeviceName(PhoneName.hint(context))
    }

    /** Every join introduces this phone by name: the typed one, else [suggestDeviceName]; never left to a key suffix. */
    private suspend fun proposedName(typed: String): String = PhoneName.proposed(typed) { suggestDeviceName() }

    override fun discardIdentity() { pending?.close(); pending = null }

    private fun mapVpnPlan(plan: uniffi.tunlion_core.VpnPlan) = CoreVpnPlan(
        addresses = plan.addresses.map { CoreVpnPrefix(it.address, it.prefix.toInt()) },
        routes = plan.routes.map { CoreVpnPrefix(it.address, it.prefix.toInt()) },
        dnsServer = plan.dnsServer,
        searchDomains = plan.searchDomains,
        exitNode = plan.exitNode,
        exitNodeRefusal = plan.exitNodeRefusal,
        exitNodes = plan.exitNodes,
        exitRows = plan.exitRows.map { CoreExitRow(it.value, it.label) },
        exitPicked = plan.exitPicked,
        exitRefused = plan.exitRefused.map { CoreExitRefusal(it.name, it.reason) },
    )

    override suspend fun vpnPlan(): CoreVpnPlan? = withContext(Dispatchers.IO) {
        try { mapVpnPlan(session.vpnPlan()) }
        catch (cancelled: CancellationException) { throw cancelled }
        catch (_: CoreException) { null }
    }

    override suspend fun setExitNode(choice: String): CoreResult = guarded {
        withContext(Dispatchers.IO) {
            try {
                session.vpnSetExitNode(choice)
                if (EngineState.phase.value == EnginePhase.AVAILABLE) {
                    context.startService(Intent(context, AvailabilityService::class.java).setAction("reconfigure"))
                }
                CoreResult.Success
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (error: CoreException) { coreFailure(error) }
        }
    }

    /** Native plan for the VPN service to apply. */
    internal fun vpnPlanNative(): uniffi.tunlion_core.VpnPlan = session.vpnPlan()
    internal fun installVpnTun(fd: Int, upstreamDns: List<String>) = session.vpnInstallTun(fd, upstreamDns)
    internal fun replaceVpnTun(fd: Int) = session.vpnReplaceTun(fd)
    internal fun clearVpnTun() = session.vpnClearTun()

    override suspend fun start(): CoreResult = guarded {
        if (transfer.isLocked) return@guarded CoreResult.Failure(CoreErrorKind.DENIED, "Wait for the transfer to finish before turning availability on.")
        if (EngineState.phase.value == EnginePhase.AVAILABLE) return@guarded CoreResult.Success
        if (EngineState.phase.value != EnginePhase.OFF) return@guarded CoreResult.Failure(CoreErrorKind.DENIED,
            "Confirm the receiver is off before restarting it.")
        EngineState.phase.value = EnginePhase.STARTING
        // The person's choice: an update or a reboot brings it back (AvailabilityRestart).
        AvailabilityChoice.set(context, true)
        try {
            ContextCompat.startForegroundService(context, Intent(context, AvailabilityService::class.java))
            EngineState.phase.first { it == EnginePhase.AVAILABLE || it == EnginePhase.FAILED || it == EnginePhase.OFF }
        } catch (cancelled: CancellationException) {
            withContext(NonCancellable) { stop() }
            throw cancelled
        } catch (error: Exception) {
            EngineState.phase.value = EnginePhase.FAILED
            throw error
        }
        if (EngineState.phase.value == EnginePhase.AVAILABLE) CoreResult.Success
        else CoreResult.Failure(CoreErrorKind.INTERNAL, EngineState.error ?: "The receiver could not start.")
    }

    override suspend fun stop(): CoreResult = guarded {
        AvailabilityChoice.set(context, false)
        if (EngineState.phase.value == EnginePhase.OFF) {
            withContext(Dispatchers.IO) { session.stop() }
            EngineState.error = null
            return@guarded CoreResult.Success
        }
        EngineState.phase.value = EnginePhase.STOPPING
        context.startService(Intent(context, AvailabilityService::class.java).setAction("stop"))
        EngineState.phase.first { it == EnginePhase.OFF || it == EnginePhase.FAILED }
        if (EngineState.phase.value == EnginePhase.OFF) CoreResult.Success
        else CoreResult.Failure(CoreErrorKind.INTERNAL, EngineState.error ?: "The receiver has not confirmed stopping.")
    }

    internal fun startReceiver() = session.start()
    internal fun stopReceiver() = session.stop()
    internal fun receiverState() = session.status().engine

    /**
     * Redeem a spoken or linked code through the core: start the ceremony,
     * then poll `wait_redeem` to its terminal state (the core owns the
     * rendezvous, PAKE proof and commit; see Core::redeem_join_code).
     * Joining IS setup: a phone with no identity yet gets its device key
     * created by the core as the join's first step, so nothing here ever
     * sends the person away to set up and come back. The name the person
     * chose for this phone rides along as the proposed name the inviter
     * files this device under.
     */
    override suspend fun joinCode(code: String, name: String): CoreJoinOutcome = withContext(Dispatchers.IO) {
        val id = try {
            session.redeemJoinCode(code, null, proposedName(name))
        } catch (cancelled: CancellationException) { throw cancelled }
        catch (error: CoreException) {
            return@withContext CoreJoinOutcome.Failed(coreFailure(error))
        }
        try {
            while (true) {
                val status = session.waitRedeem(id, 5uL)
                when (status.state) {
                    uniffi.tunlion_core.RedeemState.COMMITTED ->
                        return@withContext CoreJoinOutcome.Joined(
                            joiningLine = status.result?.joiningLine,
                            devicePub = status.result?.devicePub.orEmpty(),
                            owned = !status.result?.ownerName.isNullOrEmpty(),
                        )
                    uniffi.tunlion_core.RedeemState.FAILED -> {
                        val text = status.failure ?: "Joining with the code did not finish. Nothing was joined."
                        return@withContext CoreJoinOutcome.Failed(CoreResult.Failure(mapFailureKind(status.failureKind), text))
                    }
                    uniffi.tunlion_core.RedeemState.ENDED ->
                        return@withContext CoreJoinOutcome.Failed(CoreResult.Failure(
                            CoreErrorKind.CANCELLED, "Joining was stopped. Nothing was joined."))
                    else -> { /* Connecting/Proving: keep polling. */ }
                }
            }
        } catch (cancelled: CancellationException) {
            try { session.endRedeem(id) } catch (_: Exception) { }
            throw cancelled
        } catch (error: CoreException) {
            return@withContext CoreJoinOutcome.Failed(coreFailure(error))
        }
        @Suppress("UNREACHABLE_CODE") throw IllegalStateException("redeem poll exited without a terminal state")
    }

    /** The core parses, verifies and judges expiry. This only projects its record. */
    override suspend fun previewInvitation(bytes: ByteArray): InvitationPreviewResult = withContext(Dispatchers.IO) {
        try {
            val preview = session.previewInvitation(bytes)
            InvitationPreviewResult.Previewed(InvitationPreview(
                ownerName = preview.ownerName,
                relationship = when (preview.relationship) {
                    NativeEnrollmentRelationship.ORDINARY_PAIR -> InvitationRelationship.ORDINARY_PAIR
                    NativeEnrollmentRelationship.OWN_DEVICE -> InvitationRelationship.OWN_DEVICE
                    NativeEnrollmentRelationship.OTHER_PERSON -> InvitationRelationship.OTHER_PERSON
                    NativeEnrollmentRelationship.TEMPORARY_WORKER -> InvitationRelationship.TEMPORARY_WORKER
                    NativeEnrollmentRelationship.UNKNOWN -> InvitationRelationship.UNKNOWN
                },
                requestedCapabilities = preview.requestedCapabilities,
                expires = preview.expires.toLong(),
                maxOffline = preview.maxOffline.toLong(),
                maxUses = preview.maxUses?.toLong(),
                reusable = preview.reusable,
                ephemeral = preview.ephemeral,
                expired = preview.expired,
            ))
        } catch (cancelled: CancellationException) { throw cancelled }
        catch (error: CoreException) { InvitationPreviewResult.Failed(coreFailure(error)) }
        catch (_: Exception) { InvitationPreviewResult.Failed(CoreResult.Failure(CoreErrorKind.INTERNAL,
            "The native core could not preview the invitation. Nothing was joined.")) }
    }

    /**
     * Join on the core's engine slot with the caller's exact bytes. The core
     * re-verifies the token and its expiry; this adapter decides nothing.
     */
    override suspend fun joinInvitation(bytes: ByteArray, name: String): CoreJoinOutcome {
        // The core's own line for a signed own-device invitation, verbatim.
        var joiningLine: String? = null
        var devicePub = ""
        val result = runTransfer {
            try {
                val joined = session.joinInvitation(bytes, proposedName(name), null)
                joiningLine = joined.joiningLine
                devicePub = joined.devicePub
                CoreResult.Success
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (error: CoreException) { coreFailure(error) }
        }
        return when (result) {
            CoreResult.Success -> CoreJoinOutcome.Joined(joiningLine, devicePub)
            is CoreResult.Failure -> CoreJoinOutcome.Failed(result)
        }
    }

    // Codes are signed by the owner identity: only a phone that holds it (a fingerprint) makes one.
    override val canInvite: Boolean get() = cached.fingerprint != null
    @Volatile private var inviteId: String? = null
    /** One of my devices joins by code (the core's owner_join), never by an invitation. */
    @Volatile private var ownJoinId: String? = null
    /** The question already handed to the screen, so a wait returns only on a change. */
    @Volatile private var askedKey: String? = null

    /** The core's make_join_code, after this phone's receiver is on (the app's own start, with its service). */
    override suspend fun invite(kind: CoreInviteKind, lengthSecs: Long): CoreInviteResult {
        if (EngineState.phase.value != EnginePhase.AVAILABLE) {
            val started = start()
            if (started is CoreResult.Failure) return CoreInviteResult.Failed(started)
        }
        return withContext(Dispatchers.IO) {
            try {
                inviteId?.let { old -> try { session.endJoinCode(old) } catch (_: CoreException) { } }
                ownJoinId?.let { old -> try { session.endOwnerJoin(old) } catch (_: CoreException) { } }
                inviteId = null; ownJoinId = null; askedKey = null
                if (kind == CoreInviteKind.OWN_DEVICE) return@withContext ownDeviceCode()
                // The one code this makes besides your own device's: a person's.
                val code = session.makeJoinCode(uniffi.tunlion_core.JoinCodeKind.PERSON,
                    uniffi.tunlion_core.JoinCodeRequest(lengthSecs.toULong(), null, emptyList(), false, null))
                inviteId = code.id
                val text = String(code.token, Charsets.UTF_8)
                code.token.fill(0)
                CoreInviteResult.Made(CoreInvite(text, text, code.expiresAt.toLong()))
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (error: CoreException) { CoreInviteResult.Failed(coreFailure(error)) }
        }
    }

    /** One of my devices: the core hosts the code ceremony; the code arrives first, then its question. */
    private fun ownDeviceCode(): CoreInviteResult {
        val id = session.ownerJoinBegin(uniffi.tunlion_core.OwnerJoinRequest(null))
        ownJoinId = id
        while (true) {
            val status = session.waitOwnerJoin(id, 30uL)
            val code = status.code
            val link = status.link
            val expiresAt = status.expiresAt
            if (code != null && link != null && expiresAt != null) {
                return CoreInviteResult.Made(CoreInvite(code, link, expiresAt.toLong()))
            }
            when (status.state) {
                uniffi.tunlion_core.OwnerJoinState.STARTING -> Unit
                else -> return CoreInviteResult.Failed(CoreResult.Failure(CoreErrorKind.UNREACHABLE, status.failure ?: "no code came back"))
            }
        }
    }

    /** Follows one of my devices joining: its question once, then how it ended. */
    private suspend fun waitOwnJoin(id: String): CoreInviteEnd {
        while (true) {
            val status = try { session.waitOwnerJoin(id, 60uL) }
                catch (cancelled: CancellationException) { throw cancelled }
                catch (error: CoreException) { return CoreInviteEnd.Ended(coreFailure(error).message) }
            when (status.state) {
                uniffi.tunlion_core.OwnerJoinState.ASKING -> {
                    val q = status.question ?: continue
                    if (askedKey != q.devicePub) {
                        askedKey = q.devicePub
                        return CoreInviteEnd.Asking(q.name, q.lines)
                    }
                }
                uniffi.tunlion_core.OwnerJoinState.ENROLLED -> {
                    val joined = status.joined ?: return CoreInviteEnd.Expired
                    val device = try { refresh().devices.firstOrNull { it.id == joined.devicePub || it.name == joined.name } }
                        catch (cancelled: CancellationException) { throw cancelled } catch (_: Exception) { null }
                    return CoreInviteEnd.Joined(device ?: CoreDevice(joined.devicePub, joined.name, null, null, "", false, false))
                }
                uniffi.tunlion_core.OwnerJoinState.DECLINED, uniffi.tunlion_core.OwnerJoinState.FAILED ->
                    return CoreInviteEnd.Ended(status.failure ?: "Nothing was added.")
                uniffi.tunlion_core.OwnerJoinState.ENDED -> return CoreInviteEnd.Expired
                else -> Unit
            }
        }
    }

    override suspend fun answerInvite(yes: Boolean) {
        val id = ownJoinId ?: return
        withContext(Dispatchers.IO) { try { session.ownerJoinAnswer(id, yes) } catch (_: CoreException) { } }
    }

    /** Follows the current code until someone joins or it ends (repeated waits, as the core asks). */
    override suspend fun waitInvite(): CoreInviteEnd = withContext(Dispatchers.IO) {
        ownJoinId?.let { return@withContext waitOwnJoin(it) }
        val id = inviteId ?: return@withContext CoreInviteEnd.Expired
        while (true) {
            val status = try { session.waitJoinCode(id, 60uL) }
                catch (cancelled: CancellationException) { throw cancelled }
                catch (_: CoreException) { return@withContext CoreInviteEnd.Expired }
            status.joined.firstOrNull()?.let { joined ->
                val device = try { refresh().devices.firstOrNull { it.id == joined.devicePub || it.name == joined.name } }
                    catch (cancelled: CancellationException) { throw cancelled } catch (_: Exception) { null }
                return@withContext CoreInviteEnd.Joined(device ?: CoreDevice(joined.devicePub, joined.name, null, null, "", false, false))
            }
            when (status.state) {
                uniffi.tunlion_core.JoinCodeState.Waiting, uniffi.tunlion_core.JoinCodeState.NotListening -> Unit
                else -> return@withContext CoreInviteEnd.Expired
            }
        }
        CoreInviteEnd.Expired
    }

    override suspend fun endInvite() {
        val own = ownJoinId
        val id = inviteId
        ownJoinId = null; inviteId = null; askedKey = null
        withContext(Dispatchers.IO) {
            own?.let { try { session.endOwnerJoin(it) } catch (_: CoreException) { } }
            id?.let { try { session.endJoinCode(it) } catch (_: CoreException) { } }
        }
    }

    override val canJoinWithKey: Boolean get() = true
    /** Off the UI thread (runTransfer); the key bytes are wiped here once the core has its copy. */
    override suspend fun joinWithKey(key: ByteArray, name: String): CoreJoinOutcome {
        var devicePub = ""
        var joiningLine: String? = null
        val result = try {
            runTransfer {
                try {
                    val joined = session.joinWithKey(key, proposedName(name), null)
                    devicePub = joined.devicePub
                    joiningLine = joined.joiningLine
                    CoreResult.Success
                } catch (cancelled: CancellationException) { throw cancelled }
                catch (error: CoreException) { coreFailure(error) }
            }
        } finally { key.fill(0) }
        return when (result) {
            CoreResult.Success -> CoreJoinOutcome.Joined(joiningLine, devicePub)
            is CoreResult.Failure -> CoreJoinOutcome.Failed(result)
        }
    }

    /** The core reads a held link (`reach`): Check connection is offered. */
    override val canProbe: Boolean get() = true

    /** One look at the engine's held link; blocking up to about 4 s, so off the main thread. */
    override suspend fun probe(name: String): CoreProbe = withContext(Dispatchers.IO) {
        try {
            when (val p = session.probe(name)) {
                is NativeLinkProbe.Link -> CoreProbe.Link(p.relayed, routeWord(p.route), p.rttMs?.toLong())
                NativeLinkProbe.NoLink -> CoreProbe.NoLink
                NativeLinkProbe.NotRunning -> CoreProbe.NoLink
            }
        } catch (cancelled: CancellationException) { throw cancelled }
        catch (_: CoreException) { CoreProbe.NoLink }
    }

    /** The engine's route label, in the words the device page uses. */
    private fun routeWord(route: String) = when {
        route == "lan" -> "lan"
        route == "relay" -> "relay"
        route.startsWith("direct") -> "direct"
        // Never claim direct for a route the engine did not name: say only that a link is up.
        else -> "link"
    }

    override suspend fun deviceFacts(name: String): CoreDeviceFacts? = withContext(Dispatchers.IO) {
        try {
            session.deviceFacts(name)?.let { f ->
                CoreDeviceFacts(meshIpv4 = f.meshIpv4, meshIpv6 = f.meshIpv6, meshName = f.meshName, os = f.os,
                    lastSeen = f.lastSeen?.toLong(), deviceKeyShort = f.deviceKeyShort,
                    deviceKeyFull = f.deviceKey)
            }
        } catch (cancelled: CancellationException) { throw cancelled }
        catch (_: CoreException) { null }
    }

    override suspend fun ownerKey(): CoreOwnerKeyState = withContext(Dispatchers.IO) {
        try {
            when (session.ownerKeyStatus().state) {
                NativeOwnerKeyState.NO_MESH -> CoreOwnerKeyState.NO_MESH
                NativeOwnerKeyState.NOT_SET_UP -> CoreOwnerKeyState.NOT_SET_UP
                NativeOwnerKeyState.READY -> CoreOwnerKeyState.READY
                NativeOwnerKeyState.OTHER_KEY_HERE -> CoreOwnerKeyState.OTHER_KEY_HERE
                NativeOwnerKeyState.NOT_COUNTING -> CoreOwnerKeyState.NOT_COUNTING
            }
        } catch (cancelled: CancellationException) { throw cancelled }
        catch (_: CoreException) { CoreOwnerKeyState.UNAVAILABLE }
    }

    override suspend fun enrolOwnerKey(publicKey: ByteArray, words: String): CoreResult = withContext(Dispatchers.IO) {
        try {
            session.ownerKeyEnrol(publicKey, words)
            CoreResult.Success
        } catch (cancelled: CancellationException) { throw cancelled }
        catch (_: CoreException.PhraseMismatch) { CoreResult.Failure(CoreErrorKind.INVALID_INPUT, "the recovery words did not match") }
        catch (_: CoreException.Cancelled) { CoreResult.Failure(CoreErrorKind.CANCELLED, "cancelled") }
        catch (_: CoreException.AlreadyExists) { CoreResult.Success }
        catch (error: CoreException) { coreFailure(error) }
    }

    override suspend fun enrolDevice(deviceKey: String): CoreResult = withContext(Dispatchers.IO) {
        try {
            session.ownerEnrolDevice(deviceKey)
            CoreResult.Success
        } catch (cancelled: CancellationException) { throw cancelled }
        catch (_: CoreException.Cancelled) { CoreResult.Failure(CoreErrorKind.CANCELLED, "cancelled") }
        catch (error: CoreException) { coreFailure(error) }
    }

    /** Invitation errors carry the core's own text. Show it verbatim. */
    /** Ask my phone: the core's asks, every word the core's (frozen API v1, 10.3 and 10.11). */
    override suspend fun ownerAsks(utcOffsetMinutes: Int): CoreOwnerAsks? = withContext(Dispatchers.IO) {
        try {
            val a = session.ownerAsks(utcOffsetMinutes)
            CoreOwnerAsks(a.cards.map(::askCard),
                a.floods.map { CoreOwnerAskFlood(it.askerKey, it.line, it.freezeLabel) },
                a.notices.map { CoreOwnerAskNotice(it.tag, it.title, it.body, it.publicText) },
                a.generation.toLong())
        } catch (cancelled: CancellationException) { throw cancelled }
        catch (_: CoreException) { null }
    }

    private fun askCard(c: NativeOwnerAskCard) = CoreOwnerAskCard(c.askId, c.title, c.sub, c.detail, c.warn, c.caution,
        c.question, c.choices.map { it.toInt() }, askState(c.state), c.stateLine, c.expiresAt.toLong(), c.askerKey)

    private fun askState(s: NativeOwnerAskState) = when (s) {
        NativeOwnerAskState.OPEN -> CoreOwnerAskState.OPEN
        NativeOwnerAskState.REPLACED -> CoreOwnerAskState.REPLACED
        NativeOwnerAskState.WITHDRAWN -> CoreOwnerAskState.WITHDRAWN
        NativeOwnerAskState.EXPIRED -> CoreOwnerAskState.EXPIRED
        NativeOwnerAskState.ANSWERED_ELSEWHERE -> CoreOwnerAskState.ANSWERED_ELSEWHERE
        NativeOwnerAskState.ACCEPTED -> CoreOwnerAskState.ACCEPTED
        NativeOwnerAskState.DECLINED -> CoreOwnerAskState.DECLINED
    }

    override suspend fun ownerAskGeneration(): Long = withContext(Dispatchers.IO) { session.ownerAskGeneration().toLong() }

    override suspend fun markOwnerAskShown(askId: String) = withContext(Dispatchers.IO) {
        try { session.markOwnerAskShown(askId) } catch (_: CoreException) { }
    }

    /** Blocking: a right pick waits on the chip key's fingerprint prompt. */
    override suspend fun answerOwnerAsk(askId: String, number: Int, accept: Boolean): CoreOwnerAskAnswer = withContext(Dispatchers.IO) {
        try {
            val a = session.answerOwnerAsk(askId, number.coerceIn(0, 255).toUByte(), accept)
            CoreOwnerAskAnswer(when (a.result) {
                NativeOwnerAskResult.ACCEPTED -> CoreOwnerAskResult.ACCEPTED
                NativeOwnerAskResult.DECLINED -> CoreOwnerAskResult.DECLINED
                NativeOwnerAskResult.WRONG_NUMBER -> CoreOwnerAskResult.WRONG_NUMBER
                NativeOwnerAskResult.CANCELLED -> CoreOwnerAskResult.CANCELLED
                NativeOwnerAskResult.GONE -> CoreOwnerAskResult.GONE
                NativeOwnerAskResult.KEY_NOT_COUNTING -> CoreOwnerAskResult.KEY_NOT_COUNTING
                NativeOwnerAskResult.KEY_UNUSABLE -> CoreOwnerAskResult.KEY_UNUSABLE
                NativeOwnerAskResult.ACCEPTED_UNDELIVERED -> CoreOwnerAskResult.ACCEPTED_UNDELIVERED
                NativeOwnerAskResult.CHIP_FAILED -> CoreOwnerAskResult.CHIP_FAILED
                NativeOwnerAskResult.NOT_YET -> CoreOwnerAskResult.NOT_YET
            }, a.line)
        } catch (cancelled: CancellationException) { throw cancelled }
        catch (error: CoreException) { CoreOwnerAskAnswer(CoreOwnerAskResult.GONE, coreFailure(error).message) }
    }

    override suspend fun ownerAskHistory(utcOffsetMinutes: Int): List<CoreOwnerAskHistoryRow> = withContext(Dispatchers.IO) {
        try { session.ownerAskHistory(utcOffsetMinutes).map { CoreOwnerAskHistoryRow(it.title, it.outcome, it.at.toLong(), it.atText) } }
        catch (cancelled: CancellationException) { throw cancelled }
        catch (_: CoreException) { emptyList() }
    }

    override suspend fun ownerFreezeDevice(deviceKey: String): String? = withContext(Dispatchers.IO) {
        try { session.ownerFreezeDevice(deviceKey) }
        catch (cancelled: CancellationException) { throw cancelled }
        catch (error: CoreException) { coreFailure(error).message }
    }

    override suspend fun ownerActionsFor(deviceKey: String): Set<CoreOwnerActionKind> = withContext(Dispatchers.IO) {
        try {
            session.ownerActionsFor(deviceKey).mapNotNull {
                when (it) {
                    uniffi.tunlion_core.OwnerActionKind.REMOVE -> CoreOwnerActionKind.REMOVE
                    uniffi.tunlion_core.OwnerActionKind.UNFREEZE -> CoreOwnerActionKind.UNFREEZE
                    uniffi.tunlion_core.OwnerActionKind.RENAME -> CoreOwnerActionKind.RENAME
                    uniffi.tunlion_core.OwnerActionKind.FREEZE -> CoreOwnerActionKind.FREEZE
                    else -> null
                }
            }.toSet()
        } catch (cancelled: CancellationException) { throw cancelled }
        catch (error: CoreException) { emptySet() }
    }

    private fun nativeRequest(r: CoreOwnerActionRequest) = uniffi.tunlion_core.OwnerActionRequest(
        kind = when (r.kind) {
            CoreOwnerActionKind.REMOVE -> uniffi.tunlion_core.OwnerActionKind.REMOVE
            CoreOwnerActionKind.UNFREEZE -> uniffi.tunlion_core.OwnerActionKind.UNFREEZE
            CoreOwnerActionKind.RENAME -> uniffi.tunlion_core.OwnerActionKind.RENAME
            CoreOwnerActionKind.FREEZE -> uniffi.tunlion_core.OwnerActionKind.FREEZE
            CoreOwnerActionKind.REVOKE -> uniffi.tunlion_core.OwnerActionKind.REVOKE
            CoreOwnerActionKind.NEVER -> uniffi.tunlion_core.OwnerActionKind.NEVER
            CoreOwnerActionKind.GRANT -> uniffi.tunlion_core.OwnerActionKind.GRANT
        },
        deviceKey = r.deviceKey, newName = r.newName, grant = r.grant, verb = r.verb,
        granteeKey = r.granteeKey, until = r.until?.toULong())

    /** The phone's offset from UTC: a fact the core cannot read, used to word dates. */
    private fun utcOffsetMinutes(): Int = java.time.ZoneId.systemDefault().rules.getOffset(java.time.Instant.now()).totalSeconds / 60

    override suspend fun ownerActionBegin(request: CoreOwnerActionRequest): CoreOwnerActionResult<CoreOwnerActionScreen> =
        withContext(Dispatchers.IO) {
            try {
                val s = session.ownerActionBegin(nativeRequest(request), utcOffsetMinutes())
                CoreOwnerActionResult.Ok(CoreOwnerActionScreen(s.title, s.lines,
                    s.items.map { CoreOwnerActionItem(it.id, it.text, it.keepable, it.keep, it.whyNot) }, s.question, s.defaultYes))
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (error: CoreException) { CoreOwnerActionResult.Failed(coreFailure(error).message) }
        }

    // Rules and groups: the core's JSON, the same contract the fixtures and the CLI use.
    private val access = AccessCore { session }
    override suspend fun accessRules(): String = access.rules()
    override suspend fun accessGroups(): String = access.groups()
    override suspend fun accessPreview(change: AccessChange): String = access.preview(change)
    override suspend fun accessApply(change: AccessChange): String = access.apply(change)

    override suspend fun ownerGrants(): List<CoreOwnerGrant> = withContext(Dispatchers.IO) {
        try { session.ownerGrants(utcOffsetMinutes()).map { CoreOwnerGrant(it.id, it.sentence, it.targetKey, it.counts) } }
        catch (cancelled: CancellationException) { throw cancelled }
        catch (_: CoreException) { emptyList() }
    }

    override suspend fun ownerActionAnswer(request: CoreOwnerActionRequest, keep: List<String>, consent: Boolean): CoreOwnerActionResult<List<String>> =
        withContext(Dispatchers.IO) {
            try { CoreOwnerActionResult.Ok(session.ownerActionAnswer(nativeRequest(request), keep, consent, utcOffsetMinutes()).lines) }
            catch (cancelled: CancellationException) { throw cancelled }
            catch (error: CoreException) { CoreOwnerActionResult.Failed(coreFailure(error).message) }
        }

    override suspend fun phoneRequests(): List<CorePhoneRequest> = withContext(Dispatchers.IO) {
        try { session.phoneRequests(utcOffsetMinutes()).map { r ->
            CorePhoneRequest(r.id, when (r.kind) {
                uniffi.tunlion_core.PhoneRequestKind.NETWORK -> CorePhoneRequestKind.NETWORK
                uniffi.tunlion_core.PhoneRequestKind.EXIT -> CorePhoneRequestKind.EXIT
                uniffi.tunlion_core.PhoneRequestKind.ACCESS -> CorePhoneRequestKind.ACCESS
            }, r.title, r.asker, r.askerKind, coreButtons(r.buttons), r.warning,
                r.lengths.map { CorePhoneLength(it.value, it.label, it.sentence) }, r.defaultLength,
                r.canApprove, r.canDecline, r.cannotLine)
        } } catch (cancelled: CancellationException) { throw cancelled }
        catch (_: CoreException) { emptyList() }
    }

    private fun coreButtons(b: uniffi.tunlion_core.PhoneButtons) = CoreButtons(b.yes, b.no, b.yesHighlighted)

    private suspend fun coreLine(call: () -> String): CoreOwnerActionResult<String> = withContext(Dispatchers.IO) {
        try { CoreOwnerActionResult.Ok(call()) }
        catch (cancelled: CancellationException) { throw cancelled }
        catch (error: CoreException) { CoreOwnerActionResult.Failed(coreFailure(error).message) }
    }

    override suspend fun answerPhoneRequest(id: String, approve: Boolean, length: String?) =
        coreLine { session.phoneAnswerRequest(utcOffsetMinutes(), id, approve, length) }

    override suspend fun askNetwork(routerKey: String, cidr: String) = coreLine { session.phoneAskNetwork(routerKey, cidr) }

    override suspend fun phoneNetworks(): List<CorePhoneNetwork> = withContext(Dispatchers.IO) {
        try { session.phoneNetworks().map {
            CorePhoneNetwork(it.routerKey, it.router, it.cidr, when (it.state) {
                uniffi.tunlion_core.PhoneNetworkState.IN_USE -> CoreNetworkState.IN_USE
                uniffi.tunlion_core.PhoneNetworkState.GRANTED -> CoreNetworkState.GRANTED
                uniffi.tunlion_core.PhoneNetworkState.ASKED -> CoreNetworkState.ASKED
                uniffi.tunlion_core.PhoneNetworkState.NOT_GRANTED -> CoreNetworkState.NOT_GRANTED
                uniffi.tunlion_core.PhoneNetworkState.REFUSED -> CoreNetworkState.REFUSED
            }, it.refusal)
        } } catch (cancelled: CancellationException) { throw cancelled }
        catch (_: CoreException) { emptyList() }
    }

    override suspend fun routerPage(routerKey: String): CoreRouterPage? = withContext(Dispatchers.IO) {
        try {
            val p = session.phoneRouterPage(routerKey)
            fun users(u: List<uniffi.tunlion_core.PhoneRouterUser>) = u.map { CoreRouterUser(it.who, it.grantId) }
            CoreRouterPage(p.key, p.name, p.forwards, p.networks.map { CoreRouterNetwork(it.cidr, users(it.users)) },
                users(p.exitUsers), p.choices.map { CoreGrantChoice(it.verb, it.label, coreButtons(it.buttons)) })
        } catch (cancelled: CancellationException) { throw cancelled }
        catch (_: CoreException) { null }
    }

    private fun mapFailureKind(kind: uniffi.tunlion_core.CoreErrorKind?): CoreErrorKind = when (kind) {
        uniffi.tunlion_core.CoreErrorKind.USAGE -> CoreErrorKind.INVALID_INPUT
        uniffi.tunlion_core.CoreErrorKind.UNREACHABLE -> CoreErrorKind.UNREACHABLE
        uniffi.tunlion_core.CoreErrorKind.REFUSED -> CoreErrorKind.DENIED
        uniffi.tunlion_core.CoreErrorKind.PARTIAL -> CoreErrorKind.PARTIAL
        uniffi.tunlion_core.CoreErrorKind.CANCELLED -> CoreErrorKind.CANCELLED
        uniffi.tunlion_core.CoreErrorKind.IO -> CoreErrorKind.LOCAL_RESOURCE
        uniffi.tunlion_core.CoreErrorKind.IDENTITY -> CoreErrorKind.NO_IDENTITY
        uniffi.tunlion_core.CoreErrorKind.CONFIG,
        uniffi.tunlion_core.CoreErrorKind.INTERNAL,
        null -> CoreErrorKind.INTERNAL
    }

    private fun coreFailure(error: CoreException): CoreResult.Failure {
        val text = when (error) {
            is CoreException.Io -> error.v1
            is CoreException.Identity -> error.v1
            is CoreException.Config -> error.v1
            is CoreException.Usage -> error.v1
            is CoreException.Unreachable -> error.v1
            is CoreException.Refused -> error.v1
            is CoreException.Partial -> error.v1
            is CoreException.Engine -> error.v1
            is CoreException.Stop -> error.v1
            // Unit variants carry no text across the binding; name the variant.
            else -> "The core reported ${error.javaClass.simpleName}."
        }
        val kind = when (error) {
            is CoreException.Usage -> CoreErrorKind.INVALID_INPUT
            is CoreException.Unreachable -> CoreErrorKind.UNREACHABLE
            is CoreException.Refused -> CoreErrorKind.DENIED
            is CoreException.Partial -> CoreErrorKind.PARTIAL
            is CoreException.Cancelled -> CoreErrorKind.CANCELLED
            is CoreException.Io -> CoreErrorKind.LOCAL_RESOURCE
            else -> CoreErrorKind.INTERNAL
        }
        return CoreResult.Failure(kind, text)
    }

    override suspend fun receiveCode(code: String): CoreResult = runTransfer {
        val summary = session.receiveCode(code, inbox.absolutePath, true, 300uL)
        val receipts = receivedFiles().records()
        if (summary.stored.any { stored -> receipts.none { record ->
                record.optString("stored") == File(inbox, stored.storedName).absolutePath &&
                    record.optString("sha256").equals(stored.sha256, ignoreCase = true) && record.optBoolean("ok")
            } }) return@runTransfer CoreResult.Failure(CoreErrorKind.LOCAL_RESOURCE,
            "Files arrived in the private inbox, but their durable receipt is unavailable. They have not been exported. Do not clear app storage.")
        publishInbox()
        if (summary.refused.isNotEmpty()) CoreResult.Failure(CoreErrorKind.PARTIAL,
            "${summary.stored.size} received; ${summary.refused.size} refused. " + summary.refused.joinToString { it.message })
        else CoreResult.Success
    }

    override suspend fun sendFiles(deviceId: String?, files: List<Uri>, onCode: (String) -> Unit): CoreResult {
        val device = deviceId?.let { id -> cached.devices.firstOrNull { it.id == id } }
        if (deviceId != null && device == null) return CoreResult.Failure(CoreErrorKind.UNKNOWN_DEVICE, "The device is not in the current core snapshot. Return to Devices and refresh.")
        if (files.isEmpty()) return CoreResult.Failure(CoreErrorKind.INVALID_INPUT, "Choose files first.")
        return runTransfer {
            lastSend = null
            val staging = File(context.cacheDir, "send-${UUID.randomUUID()}")
            check(staging.mkdirs())
            try {
                val paths = files.mapIndexed { index, uri ->
                    val raw = context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
                        if (it.moveToFirst()) it.getString(0) else null
                    }
                    val name = raw?.let { File(it).name }?.takeUnless { it.isBlank() || it == "." || it == ".." } ?: "file-$index"
                    val folder = File(staging, index.toString()).apply { check(mkdir()) }
                    File(folder, name).also { target ->
                        context.contentResolver.openInputStream(uri).use { input ->
                            checkNotNull(input) { "The selected file is no longer readable" }
                            target.outputStream().use { output ->
                                val bytes = ByteArray(64 * 1024)
                                while (true) {
                                    currentCoroutineContext().ensureActive()
                                    val count = input.read(bytes)
                                    if (count < 0) break
                                    output.write(bytes, 0, count)
                                }
                            }
                        }
                    }.absolutePath
                }
                currentCoroutineContext().ensureActive()
                val sent = if (device == null) {
                    val created = session.createCode(paths, 300uL)
                    withContext(Dispatchers.Main) { onCode(created.code) }
                    session.waitSend()
                } else session.sendToDevice(paths, device.name, 300uL)
                lastSend = CoreSendReport(sent.files.map { CoreSentFile(it.name, it.delivered, it.storedName) }, device?.name)
                val missing = sent.files.filterNot { it.delivered }
                if (sent.files.size != paths.size || missing.isNotEmpty())
                    CoreResult.Failure(CoreErrorKind.PARTIAL,
                        "${sent.files.count { it.delivered }} of ${paths.size} files were acknowledged as delivered by the receiver." +
                            missing.joinToString(prefix = " Not acknowledged: ", separator = ", ") { it.name })
                else CoreResult.Success
            } finally { staging.deleteRecursively() }
        }
    }

    /**
     * One device's typed local policy. The core is strict here: a corrupt
     * store is an error, never an empty policy. The core's reason strings are
     * carried through verbatim and the UI shows them as the authority.
     */
    override suspend fun devicePolicy(name: String): CoreDevicePolicyResult = withContext(Dispatchers.IO) {
        try {
            CoreDevicePolicyResult.Loaded(mapDevicePolicy(session.devicePolicy(name)))
        } catch (cancelled: CancellationException) { throw cancelled }
        catch (error: CoreException) { CoreDevicePolicyResult.Failed(coreFailure(error)) }
        catch (_: Exception) { CoreDevicePolicyResult.Failed(CoreResult.Failure(CoreErrorKind.INTERNAL,
            "The native core could not read this device's local policy. Nothing was changed.")) }
    }

    /** Forget: the core writes the key block, revokes grants, removes the record last. */
    override suspend fun forgetDevice(name: String): CoreRemovalResult = removal {
        session.forgetDevice(name)
    }

    /** Cut off: the core keeps the record and writes the revocation marker. */
    override suspend fun cutOffDevice(name: String): CoreRemovalResult = removal {
        session.cutOffDevice(name)
    }

    /** Restore: lift this phone's refusal by name; a forgotten record is not recreated. */
    override suspend fun restoreDevice(name: String): CoreRemovalResult = removal {
        session.restoreDevice(name)
    }

    /** Grant one action's capability. No screen calls this yet; the receipt is the answer. */
    override suspend fun grantCapability(device: String, action: CoreActionKind): CoreCapabilityResult =
        capability { session.grantCapability(device, nativeAction(action)) }

    /** Revoke one action's capability. A ceiling-held action is refused by the core, not faked. */
    override suspend fun revokeCapability(device: String, action: CoreActionKind): CoreCapabilityResult =
        capability { session.revokeCapability(device, nativeAction(action)) }

    private suspend fun removal(call: () -> NativeRemovalReceipt): CoreRemovalResult = withContext(Dispatchers.IO) {
        try {
            CoreRemovalResult.Removed(mapRemovalReceipt(call()))
        } catch (cancelled: CancellationException) { throw cancelled }
        catch (error: CoreException) { CoreRemovalResult.Failed(coreFailure(error)) }
        catch (_: Exception) { CoreRemovalResult.Failed(CoreResult.Failure(CoreErrorKind.INTERNAL,
            "The native core could not finish this removal. Its stores were not reported as changed.")) }
    }

    private suspend fun capability(call: () -> NativeCapabilityReceipt): CoreCapabilityResult = withContext(Dispatchers.IO) {
        try {
            CoreCapabilityResult.Edited(mapCapabilityReceipt(call()))
        } catch (cancelled: CancellationException) { throw cancelled }
        catch (error: CoreException) { CoreCapabilityResult.Failed(coreFailure(error)) }
        catch (_: Exception) { CoreCapabilityResult.Failed(CoreResult.Failure(CoreErrorKind.INTERNAL,
            "The native core could not finish this capability change. It did not report success.")) }
    }

    private fun nativeAction(action: CoreActionKind): NativeActionKind = when (action) {
        CoreActionKind.SEND -> NativeActionKind.SEND
        CoreActionKind.RECEIVE_INBOX -> NativeActionKind.RECEIVE_INBOX
        CoreActionKind.TERMINAL -> NativeActionKind.TERMINAL
        CoreActionKind.FOLDER -> NativeActionKind.FOLDER
    }

    /**
     * Project the core's read-only device facts. Relationship and stored
     * records are never promoted to remote authority; presence is projected
     * only from the core enum and never probed by the client.
     */
    private fun coreDevice(access: NativeDeviceAccess): CoreDevice {
        val actions = access.actions.map { action ->
            CoreAction(mapActionKind(action.action), mapAccessState(action.state), action.reason)
        }
        val presence = mapPresence(access.presence)
        return CoreDevice(
            id = access.deviceKey ?: "name:${access.name}",
            name = access.name,
            online = presence,
            // The core snapshot reports presence only today: no route word and
            // no latency ride along yet, so the link says online and no more.
            // Route and latency come from a probe (Check connection), never
            // invented here.
            route = null,
            link = linkFromPresence(presence, route = null, latencyMs = null),
            plainLine = "Stored device record from the shared core. Remote grants, reachability and delivered files are not observed.",
            canSendFiles = access.maySend,
            canOpenShell = access.mayShell,
            relationship = mapRelationship(access.relationship),
            // W7 words, never an ISO timestamp: the row reads "access ends Wed 13 Jan 2027 08:50".
            expiry = access.expiresAt?.let { "access ends " + whenWords(it.toLong()) },
            revoked = access.revoked,
            deviceKey = access.deviceKey,
            actions = actions,
            sectionHeading = access.sectionHeading,
            canForget = access.mayForget,
        )
    }

    /** Blocking FFI owns its files until it returns. Cancellation calls core.stop on another thread. */
    private suspend fun runTransfer(action: suspend () -> CoreResult): CoreResult {
        if (!transfer.tryLock()) return CoreResult.Failure(CoreErrorKind.DENIED, "A transfer is still running or stopping.")
        if (EngineState.phase.value != EnginePhase.OFF) {
            transfer.unlock()
            return CoreResult.Failure(CoreErrorKind.DENIED, "Turn availability off before a code transfer. The core currently supports one engine at a time.")
        }
        return suspendCancellableCoroutine { continuation ->
            val lifecycle = Any()
            var completed = false
            var cancelling = false
            val task = worker.launch(start = CoroutineStart.LAZY) {
                val result = guarded {
                    ContextCompat.startForegroundService(context, Intent(context, TransferService::class.java))
                    action()
                }
                if (continuation.isActive) continuation.resume(result)
            }
            task.invokeOnCompletion {
                synchronized(lifecycle) {
                    completed = true
                    if (!cancelling) {
                        context.stopService(Intent(context, TransferService::class.java))
                        transfer.unlock()
                    }
                }
            }
            continuation.invokeOnCancellation {
                val needsStop = synchronized(lifecycle) {
                    if (completed) false else { cancelling = true; true }
                }
                if (needsStop) {
                    task.cancel()
                    worker.launch {
                        try {
                            // Stop can race allocation. Keep the operation lease through cancellation and join.
                            while (!task.isCompleted) {
                                try { session.stop() }
                                catch (_: Exception) { EngineState.error = "The transfer could not be joined. Turn availability off before retrying." }
                                delay(100)
                            }
                        } finally {
                            context.stopService(Intent(context, TransferService::class.java))
                            transfer.unlock()
                        }
                    }
                }
            }
            task.start()
        }
    }

    private suspend fun guarded(action: suspend () -> CoreResult): CoreResult = try { action() }
    catch (cancelled: CancellationException) { throw cancelled }
    catch (_: CoreException.Usage) { CoreResult.Failure(CoreErrorKind.INVALID_INPUT, "Check the complete file code and selected files.") }
    catch (_: CoreException.Unreachable) { CoreResult.Failure(CoreErrorKind.UNREACHABLE, "The other device did not answer. Keep Tunlion open there and retry.") }
    catch (_: CoreException.Refused) { CoreResult.Failure(CoreErrorKind.DENIED, "The receiver refused the transfer.") }
    catch (_: CoreException.Partial) { CoreResult.Failure(CoreErrorKind.PARTIAL, "Not all files were acknowledged. The core did not return per-file delivery facts; check the receiver before retrying.") }
    catch (_: CoreException.Cancelled) { CoreResult.Failure(CoreErrorKind.CANCELLED, "Transfer cancelled.") }
    catch (_: CoreException.PhraseMismatch) { CoreResult.Failure(CoreErrorKind.INVALID_INPUT, "The recovery words did not match. Nothing was saved.") }
    catch (_: CoreException.Io) { CoreResult.Failure(CoreErrorKind.LOCAL_RESOURCE, "The native core could not read or save local data. Check free space and reopen Files. Private inbox files have been kept.") }
    catch (_: CoreException.Stop) { CoreResult.Failure(CoreErrorKind.INTERNAL, "The native engine has not confirmed stopping. Turn availability off again before retrying.") }
    catch (error: CoreException) { CoreResult.Failure(CoreErrorKind.INTERNAL,
        "The native core could not finish (${error.javaClass.simpleName}: ${error.message}). Your identity has not been replaced.") }
    catch (_: java.io.IOException) { CoreResult.Failure(CoreErrorKind.LOCAL_RESOURCE, "Could not read or save a file. Check free space and folder access. Private inbox files have been kept.") }
    catch (_: Exception) { CoreResult.Failure(CoreErrorKind.INTERNAL, "The native core could not finish. Your identity has not been replaced. Check storage and availability before retrying.") }
}
