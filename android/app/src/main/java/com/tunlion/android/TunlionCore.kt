package com.tunlion.android

/**
 * The UI depends on this boundary. Protocol and authority decisions belong to
 * the shared core, not the Android adapter.
 */
interface TunlionCore {
    fun status(): CoreStatus
    suspend fun refresh(): CoreStatus
    suspend fun prepareIdentity(): String
    suspend fun confirmIdentity(phrase: String): CoreResult
    fun discardIdentity()
    suspend fun start(): CoreResult
    suspend fun stop(): CoreResult
    /**
     * Redeem a spoken or linked pairing code through the core: rendezvous,
     * pairing proof, then commit. [name] is the name this phone proposes
     * for itself where the ceremony asks; [joinAs] is the person's choice
     * at join time (null where the credential decides).
     */
    suspend fun joinCode(code: String, name: String, joinAs: JoinAs?): CoreJoinOutcome =
        CoreJoinOutcome.Failed(CoreResult.Failure(CoreErrorKind.FEATURE_NOT_LINKED,
            "Joining with a code is not available in this build yet. Nothing was joined."))
    suspend fun receiveCode(code: String): CoreResult
    /** Ask the shared core to read an invitation. Kotlin never parses or validates the bytes. */
    suspend fun previewInvitation(bytes: ByteArray): InvitationPreviewResult
    /**
     * Join with the exact bytes the core previewed. Blocking work runs off the main thread.
     * A signed own-device invitation returns the core's consent question, which the UI must
     * put to this phone's person before anything else (see [answerOwner]).
     */
    suspend fun joinInvitation(bytes: ByteArray, name: String): CoreJoinOutcome
    /** Whether [joinWithKey] joins in this build. The join screen still recognises a key when it doesn't, and says so. */
    val canJoinWithKey: Boolean get() = false
    /**
     * Whether the core takes "One of my devices" or "Temporary" for a code or a key join. Until it
     * does, the join screen doesn't offer the choice: offering one the core ignores would be a lie.
     */
    val joinAsChoice: Boolean get() = false
    /**
     * A key join as the person chose ([joinAsChoice]). One of my devices joins as a temporary
     * member and asks the owner: the outcome is [CoreJoinOutcome.AwaitingApproval], then poll
     * [joinApproval]. Until a core takes the choice, the key alone decides.
     */
    suspend fun joinWithKey(key: ByteArray, name: String, joinAs: JoinAs?): CoreJoinOutcome = joinWithKey(key, name)
    /** Where this phone's ask to be one of the owner's devices stands; null when it never asked. Local. */
    suspend fun joinApproval(): CoreJoinApproval? = null
    /**
     * Join a mesh with a join key (`tlk_...`), given as bytes so the caller's copy can be wiped.
     * The same outcome as [joinInvitation]; a key join never carries an owner question.
     */
    suspend fun joinWithKey(key: ByteArray, name: String): CoreJoinOutcome =
        CoreJoinOutcome.Failed(CoreResult.Failure(CoreErrorKind.FEATURE_NOT_LINKED, "this build can't join with a key"))
    /**
     * The person's answer to the join's consent question, bound to that join by its
     * `devicePub`. Only an explicit yes lets this phone take that owner's mesh; anything
     * else, including leaving the screen, is a no.
     */
    suspend fun answerOwner(devicePub: String, yes: Boolean): CoreOwnerAnswer
    /**
     * A join's owner question still waiting for the person (the app was closed, or failed,
     * after the join): the app asks it again on launch. Null when nothing is waiting.
     */
    suspend fun pendingOwnerConsent(): CorePendingConsent? = null
    /** One device's typed local policy. Local read only; no network work. */
    suspend fun devicePolicy(name: String): CoreDevicePolicyResult
    /** Remove one device record on this phone. The core writes the key block first. Local only. */
    suspend fun forgetDevice(name: String): CoreRemovalResult
    /** Keep the record and mark it revoked. The peer is told on its next open. Local only. */
    suspend fun cutOffDevice(name: String): CoreRemovalResult
    /** Lift this phone's refusal for a name. A forgotten record is not recreated. */
    suspend fun restoreDevice(name: String): CoreRemovalResult
    /** Grant one action's enforcing capability. No screen calls this yet; the core decides the outcome. */
    suspend fun grantCapability(device: String, action: CoreActionKind): CoreCapabilityResult
    /** Revoke one action's enforcing capability. A ceiling-held capability is refused, not reported as success. */
    suspend fun revokeCapability(device: String, action: CoreActionKind): CoreCapabilityResult
    suspend fun sendFiles(deviceId: String?, files: List<android.net.Uri>, onCode: (String) -> Unit): CoreResult
    /** Whether [probe] reads a real link in this build. The UI offers "Check connection" only when it does. */
    val canProbe: Boolean get() = false
    /** The design demo's sample consent question (debug builds only); null in every real core. */
    val demoConsentQuestion: String? get() = null
    /** One look at the running engine's link to a device (route, rtt), never a new connection. */
    suspend fun probe(name: String): CoreProbe = CoreProbe.Unavailable
    /** What the core knows about a device beyond its policy: addresses, kind, keys. Null when it knows nothing more. */
    suspend fun deviceFacts(name: String): CoreDeviceFacts? = null
    /** Whether this phone can show a code that brings a device or a person in. Off until the core links it. */
    val canInvite: Boolean get() = false
    /** Make a code for [kind], ending after [lengthSecs] (0: at midnight). */
    suspend fun invite(kind: CoreInviteKind, lengthSecs: Long): CoreInviteResult =
        CoreInviteResult.Failed(CoreResult.Failure(CoreErrorKind.FEATURE_NOT_LINKED, "this phone can't make codes yet"))
    /** Wait until the current code is used, or ends. */
    suspend fun waitInvite(): CoreInviteEnd = CoreInviteEnd.Expired
    /** Take the current code back so it can never be claimed (Stop sharing). Who joined keeps their access. */
    suspend fun endInvite() = Unit
    /** Where this phone's security chip stands as an owner key. The core decides; local read only. */
    suspend fun ownerKey(): CoreOwnerKeyState = CoreOwnerKeyState.UNAVAILABLE
    /**
     * Add the chip key (33-byte compressed P-256) as this phone's owner key, approved by the
     * recovery words. The core checks the words first, then asks the chip signer for the one
     * fingerprint. `INVALID_INPUT` is wrong words, `CANCELLED` a cancelled fingerprint.
     */
    suspend fun enrolOwnerKey(publicKey: ByteArray, words: String): CoreResult =
        CoreResult.Failure(CoreErrorKind.FEATURE_NOT_LINKED, "this build can't add an owner key")
    /**
     * Sign `Enrol` for [deviceKey] (64 hex) with this phone's chip key: the engine the request card
     * ("ask my phone", #1075) calls to add a device as one of the owner's devices. The core words
     * the fingerprint prompt from the object. No screen calls this yet.
     */
    suspend fun enrolDevice(deviceKey: String): CoreResult =
        CoreResult.Failure(CoreErrorKind.FEATURE_NOT_LINKED, "this build can't add devices")
    /**
     * Ask my phone (frozen API v1, 10.3): asks from the owner's devices that this phone's
     * owner key can approve. Every word comes from the core. Null when the core can't
     * read them; the app then shows nothing for asks.
     */
    suspend fun ownerAsks(utcOffsetMinutes: Int): CoreOwnerAsks? = null
    /** Moves whenever [ownerAsks] would change; cheap enough to poll every 2 s. */
    suspend fun ownerAskGeneration(): Long = 0
    /** The card or its notification is on screen: the asker shows "seen". */
    suspend fun markOwnerAskShown(askId: String) = Unit
    /**
     * Answer one ask. Accept with the picked [number]: a wrong pick is a signed decline;
     * a right pick opens the chip key's prompt. Decline ignores [number] and needs no
     * fingerprint (signed by this phone's device key). Blocking work is the core's.
     */
    suspend fun answerOwnerAsk(askId: String, number: Int, accept: Boolean): CoreOwnerAskAnswer =
        CoreOwnerAskAnswer(CoreOwnerAskResult.GONE, "")
    /** Settings > Owner keys > Recent: 30 days, local. */
    suspend fun ownerAskHistory(utcOffsetMinutes: Int): List<CoreOwnerAskHistoryRow> = emptyList()
    /** The flood row's freeze, signed with this phone's owner key. Returns the core's result line. */
    suspend fun ownerFreezeDevice(deviceKey: String): String? = null
    /** Requests waiting on this phone's owner key (spec 5.1). Empty until the requests engine is linked. */
    suspend fun ownerRequests(): List<CoreRequestCard> = emptyList()
    /** Answer one request card; the core signs with the chip key and shows [CoreRequestCard.sentence]. */
    suspend fun answerRequest(id: String, accept: Boolean): CoreResult =
        CoreResult.Failure(CoreErrorKind.FEATURE_NOT_LINKED, "requests are not linked in this build")
}

enum class CoreInviteKind { OWN_DEVICE, PERSON, JOIN_KEY }
/** A code to show: the code, the QR payload (exactly what the code carries), and its end in Unix seconds. */
data class CoreInvite(val code: String, val qr: String, val expiresAt: Long)
sealed interface CoreInviteResult {
    data class Made(val invite: CoreInvite) : CoreInviteResult
    data class Failed(val failure: CoreResult.Failure) : CoreInviteResult
}
sealed interface CoreInviteEnd {
    data class Joined(val device: CoreDevice) : CoreInviteEnd
    data object Expired : CoreInviteEnd
}

/** Mirror of the core's `OwnerAskState` (frozen API v1). */
enum class CoreOwnerAskState { OPEN, REPLACED, WITHDRAWN, EXPIRED, ANSWERED_ELSEWHERE, ACCEPTED, DECLINED }

/** One ask, worded by the core. [askId] and [askerKey] are for calls only, never shown. */
@androidx.compose.runtime.Immutable
data class CoreOwnerAskCard(
    val askId: String,
    val title: String,
    val sub: String,
    val detail: List<String>,
    val warn: String?,
    val caution: String,
    val question: String,
    /** Exactly three, in display order. */
    val choices: List<Int>,
    val state: CoreOwnerAskState,
    /** The core's words for a state other than OPEN. */
    val stateLine: String?,
    /** UTC seconds: this phone's receipt plus 10 minutes. */
    val expiresAt: Long,
    val askerKey: String,
)

/** Too many asks from one device: one collapsed row, with the freeze it offers. */
@androidx.compose.runtime.Immutable
data class CoreOwnerAskFlood(val askerKey: String, val line: String, val freezeLabel: String)

/** One notification per asker, replaced by [tag]. [publicText] is the lock-screen version. */
@androidx.compose.runtime.Immutable
data class CoreOwnerAskNotice(val tag: String, val title: String, val body: String, val publicText: String)

@androidx.compose.runtime.Immutable
data class CoreOwnerAsks(
    val cards: List<CoreOwnerAskCard>,
    val floods: List<CoreOwnerAskFlood>,
    val notices: List<CoreOwnerAskNotice>,
    val generation: Long,
)

/**
 * CHIP_FAILED: the chip didn't sign this time. NOT_YET: the card wasn't marked shown, or it
 * just replaced another; check it and choose again. Both keep the card open with the core's line.
 */
enum class CoreOwnerAskResult { ACCEPTED, DECLINED, WRONG_NUMBER, CANCELLED, GONE, KEY_NOT_COUNTING, KEY_UNUSABLE, ACCEPTED_UNDELIVERED, CHIP_FAILED, NOT_YET }

/** The core's outcome for one answer, with its line (spec section 4). */
data class CoreOwnerAskAnswer(val result: CoreOwnerAskResult, val line: String)

@androidx.compose.runtime.Immutable
data class CoreOwnerAskHistoryRow(val title: String, val outcome: String, val at: Long, val atText: String)

/** Mirror of the core's `OwnerKeyState`, plus UNAVAILABLE for a build without the chip key. */
enum class CoreOwnerKeyState { UNAVAILABLE, NO_MESH, NOT_SET_UP, READY, OTHER_KEY_HERE, NOT_COUNTING }

/**
 * Approving other devices' requests from this phone (spec 5.1, 21.5). Off until the
 * requests engine (M2) gives the core a request list and an answer; the card data
 * and the switch exist so the Home section is one flag away.
 */
object OwnerRequests {
    const val ENABLED = false
}

/** One request card, as the core will word it. */
data class CoreRequestCard(val id: String, val title: String, val sentence: String, val until: String?)

/** One probe of a held link, as `tunlion reach` reads it. */
sealed interface CoreProbe {
    data class Link(val relayed: Boolean, val route: String, val rttMs: Long?) : CoreProbe
    data object NoLink : CoreProbe
    data object Unavailable : CoreProbe
}

/** Facts for the device page. Keys are short fingerprints for reading; `full` forms are for copying. */
data class CoreDeviceFacts(
    val meshIpv4: String?,
    val meshIpv6: String?,
    val meshName: String?,
    val os: String?,
    val lastSeen: Long?,
    val deviceKeyShort: String?,
    val deviceKeyFull: String?,
)

data class CoreStatus(
    val statusLoaded: Boolean = false,
    val identityLoaded: Boolean = false,
    val deviceName: String? = null,
    val fingerprint: String? = null,
    /** The core's membership: a joined phone has no owner fingerprint but is set up. */
    val membership: CoreMembership = CoreMembership.NONE,
    val engineRunning: Boolean = false,
    val engineLinked: Boolean = false,
    val devices: List<CoreDevice> = emptyList(),
    val transfers: List<CoreTransfer> = emptyList(),
    val lastSend: CoreSendReport? = null,
    val engineError: String? = null,
    /**
     * Invitation preview and join are linked. Set only from the core's typed
     * `enrollmentStatus().state`; never inferred from devices, pairing or the
     * fact that the binding exposes a method.
     */
    val enrollmentSupported: Boolean = false,
    /** The core's own reason when invitations are not linked. Never re-worded. */
    val enrollmentReason: String? = null,
    /** Spoken-code enrollment is linked. Separate from invitations: the core has no code-enrollment surface yet. */
    val codeEnrollmentSupported: Boolean = false,
) {
    val identityState: CoreIdentityState get() = when {
        !statusLoaded -> CoreIdentityState.LOADING
        fingerprint != null -> CoreIdentityState.LOCAL
        membership != CoreMembership.NONE -> CoreIdentityState.JOINED
        devices.isNotEmpty() -> CoreIdentityState.JOINED
        else -> CoreIdentityState.BLANK
    }
}

enum class CoreIdentityState { LOADING, BLANK, LOCAL, JOINED }

data class CoreTransfer(val name: String, val incoming: Boolean, val verified: Boolean, val saved: Boolean)

/** Per-file receiver acknowledgment from the most recent send in this process. */
data class CoreSendReport(val files: List<CoreSentFile>, val target: String? = null) : java.io.Serializable
data class CoreSentFile(val name: String, val delivered: Boolean, val storedName: String?) : java.io.Serializable

/**
 * One device's link state, exactly as the core reports it. The UI projects
 * these states and never computes "online" itself: a state exists only
 * where the core named it. [Online.route] and [Online.latencyMs] are null
 * whenever the core snapshot did not report them.
 */
sealed interface LinkState {
    /** Reachable now. [route] is the core's route token, [latencyMs] its last round trip. */
    data class Online(val route: String?, val latencyMs: Long?) : LinkState
    /** A first link is being established. */
    data object Connecting : LinkState
    /** A link that was up is being re-established. Calm, not an error. */
    data object Reconnecting : LinkState
    /** Not reachable. [seenText] is how long ago it was last seen, in words, when the core knows. */
    data class Offline(val seenText: String) : LinkState
    /** The core has not reached this device yet: unknown, never guessed offline. */
    data object NotReachedYet : LinkState
}

/** What the core reported about one device's presence, projected without inventing a fact. */
internal fun linkFromPresence(online: Boolean?, route: String?, latencyMs: Long?): LinkState = when (online) {
    true -> LinkState.Online(route, latencyMs)
    false -> LinkState.Offline("")
    null -> LinkState.NotReachedYet
}

/** The route word for a status line, or null when the engine named no route the designs use. */
internal fun routeWordForStatus(route: String?): String? = when {
    route == null -> null
    route == "lan" || route == "local network" || route == "local" -> "local network"
    route == "relay" || route == "relayed" -> "relayed"
    route == "direct" || route.startsWith("direct") -> "direct"
    else -> null
}

/** One device's state in the design's words: `online · relayed · 98 ms`, `offline · seen 3 hours ago`. */
internal fun linkText(link: LinkState): String = when (link) {
    is LinkState.Online -> listOfNotNull("online", routeWordForStatus(link.route),
        link.latencyMs?.let { "$it ms" }).joinToString(" · ")
    LinkState.Connecting -> "connecting"
    LinkState.Reconnecting -> "reconnecting"
    is LinkState.Offline -> if (link.seenText.isBlank()) "offline" else "offline · seen ${link.seenText}"
    LinkState.NotReachedYet -> "not reached yet"
}

/** The same state spoken as a sentence fragment, for TalkBack labels. */
internal fun linkSpoken(link: LinkState): String = linkText(link).replace(" · ", ", ")

/**
 * Rendering projection of one core `DeviceAccess` record. It evaluates no authority.
 * [online] and [route] stay for the callers that still read the raw core
 * fields; everything a person reads comes from [link].
 */
@androidx.compose.runtime.Immutable
data class CoreDevice(
    val id: String,
    val name: String,
    val online: Boolean?,
    val route: String?,
    val plainLine: String,
    val canSendFiles: Boolean,
    val canOpenShell: Boolean,
    val relationship: CoreRelationship = CoreRelationship.UNKNOWN,
    val expiry: String? = null,
    val revoked: Boolean = false,
    val actions: List<CoreAction> = emptyList(),
    val link: LinkState = linkFromPresence(online, route, null),
) : java.io.Serializable {
    // An explicit attempt is not a claim that the remote receiver authorized us.
    val canAttemptSend: Boolean get() = actions.any { it.kind == CoreActionKind.SEND && it.state == CoreAccessState.UNKNOWN }
}

enum class CoreRelationship { PAIRED, FLEET, TEMPORARY, UNKNOWN }
enum class CoreAccessState { AVAILABLE, PENDING, BLOCKED, UNSUPPORTED, UNKNOWN }
enum class CoreActionKind { SEND, RECEIVE_INBOX, TERMINAL, FOLDER }
/** One direction-named core action fact, preserved for rendering. */
@androidx.compose.runtime.Immutable
data class CoreAction(val kind: CoreActionKind, val state: CoreAccessState, val reason: String) : java.io.Serializable

/**
 * Rendering mirror of the core's `DevicePolicy`. Every field is the core's
 * value, unmodified: relationship, expiry, revocation, admission, delivery and
 * one row per action with the source of its state and the core's reason.
 */
data class CoreDevicePolicy(
    val name: String,
    val deviceKey: String?,
    val relationship: CoreRelationship,
    val expires: Long?,
    val revoked: Boolean,
    val enrollment: CoreEnrollment,
    val delivery: CoreDelivery,
    val actions: List<CoreActionPolicy>,
) : java.io.Serializable

/** Which stored fact says how this device was admitted. */
data class CoreEnrollment(
    val kind: CoreEnrollmentKind,
    val ceiling: List<String>,
    /** The core's own reason when it cannot read the admission shape. */
    val reason: String?,
) : java.io.Serializable

enum class CoreEnrollmentKind { NOT_RECORDED, OWNER_DEVICE, DELEGATED, TEMPORARY, PAIRED, UNSUPPORTED }

/** Whether a local policy change has reached the peer. */
data class CoreDelivery(val kind: CoreDeliveryKind, val at: Long?) : java.io.Serializable
enum class CoreDeliveryKind { NOT_TRACKED, PENDING, DELIVERED }

/** Where an action's state came from. A fact about the local store, never a remote claim. */
enum class CorePolicySource { RECORD, GRANT_STORE, ENROLLMENT_CEILING, DENIED, PROFILE, LINK_FACTS, KEY_BLOCK }

/** One action with the source of its state and the core's reason verbatim. */
data class CoreActionPolicy(
    val kind: CoreActionKind,
    val state: CoreAccessState,
    val source: CorePolicySource,
    val reason: String,
) : java.io.Serializable

/** What a removal request did to this phone's stores. */
enum class CoreRemovalMode { FORGET, CUT_OFF, RESTORE }

/** Whether a removal touched a live session. It never claims to have ended one. */
enum class CoreSessionsSummary { NOT_TOUCHED, ENDS_ON_RECHECK }

data class CoreLiftedKeyBlock(val name: String, val revokedAt: Long, val deviceKey: String) : java.io.Serializable

/** The facts the core reports after writing its stores. Local only by construction. */
data class CoreRemovalReceipt(
    val mode: CoreRemovalMode,
    val name: String,
    val deviceKey: String?,
    val refusedUntil: Long?,
    val recordRemoved: Boolean,
    val sessions: CoreSessionsSummary,
    val localOnly: Boolean,
    val keyBlockWritten: Boolean,
    val keyBlocksLifted: List<CoreLiftedKeyBlock>,
) : java.io.Serializable

/** What one capability edit did. Ceiling outcomes are refusals, not success. */
enum class CoreCapabilityOutcome {
    APPLIED,
    ALREADY_HELD_BY_CEILING,
    NOT_GRANTABLE_BECAUSE_CEILING,
    NOT_REVOCABLE_BECAUSE_CEILING,
    NOT_HELD,
}

data class CoreCapabilityReceipt(
    val action: CoreActionKind,
    val capability: String,
    val outcome: CoreCapabilityOutcome,
    /** True only when an owner-signed op was written to the capability store. */
    val signed: Boolean,
    /** The signed grant's horizon, when one was written. */
    val expiresAt: Long?,
    /** The delegated ceiling when the outcome is about one; empty otherwise. */
    val ceiling: List<String>,
) : java.io.Serializable

/** One typed policy read. A failure is the core's own text, never a client paraphrase. */
sealed interface CoreDevicePolicyResult {
    data class Loaded(val policy: CoreDevicePolicy) : CoreDevicePolicyResult
    data class Failed(val failure: CoreResult.Failure) : CoreDevicePolicyResult
}

/** One typed removal. Only `Removed` carries a receipt the core actually wrote. */
sealed interface CoreRemovalResult {
    data class Removed(val receipt: CoreRemovalReceipt) : CoreRemovalResult
    data class Failed(val failure: CoreResult.Failure) : CoreRemovalResult
}

/** One typed capability edit. `Edited` carries the core's own outcome, including a ceiling refusal. */
sealed interface CoreCapabilityResult {
    data class Edited(val receipt: CoreCapabilityReceipt) : CoreCapabilityResult
    data class Failed(val failure: CoreResult.Failure) : CoreCapabilityResult
}

/** Rendering mirror of the core's `CoreInvitationPreview`. Every field is the core's value, unmodified. */
data class InvitationPreview(
    val ownerName: String,
    val relationship: InvitationRelationship,
    val requestedCapabilities: List<String>,
    /** Unix seconds, as signed. */
    val expires: Long,
    /** Seconds, as signed. */
    val maxOffline: Long,
    val maxUses: Long?,
    val reusable: Boolean,
    val ephemeral: Boolean,
    /** The core's expiry verdict. Kotlin never compares clocks. */
    val expired: Boolean,
)

/** Mirror of the core's `EnrollmentRelationship`. */
enum class InvitationRelationship { ORDINARY_PAIR, OWN_DEVICE, OTHER_PERSON, TEMPORARY_WORKER, UNKNOWN }

sealed interface InvitationPreviewResult {
    data class Previewed(val preview: InvitationPreview) : InvitationPreviewResult
    data class Failed(val failure: CoreResult.Failure) : InvitationPreviewResult
}

/**
 * One invitation join. `Joined.ownerConsent` is the core's question, verbatim; null when none
 * is due. `devicePub` binds the answer to this join (the core's hex public key, never a secret).
 */
/** How a code or a join key joins this phone: chosen at join time. An invitation carries its own. */
enum class JoinAs { OWN_DEVICE, TEMPORARY }

/** Where the ask to be one of the owner's devices stands (the core's JoinApprovalState). */
enum class CoreApprovalState { WAITING, APPROVED, DECLINED, EXPIRED, CLOSED }

/**
 * The "waiting for your approval" state, as the core gives it: the number the owner's screen
 * asks for (0 when no ask was filed), this phone's short key, when the ask ends, and the line
 * to show word for word.
 */
data class CoreJoinApproval(val number: Int, val deviceShort: String, val expiresAt: Long,
    val state: CoreApprovalState, val line: String)

sealed interface CoreJoinOutcome {
    data class Joined(val ownerConsent: String?, val devicePub: String, val owned: Boolean = true) : CoreJoinOutcome
    /** Joined as a temporary member, asking to be one of the owner's devices: waiting on the owner. */
    data class AwaitingApproval(val devicePub: String, val approval: CoreJoinApproval) : CoreJoinOutcome
    data class Failed(val failure: CoreResult.Failure) : CoreJoinOutcome
}

/** What the core says an owner consent answer did. Each maps to one true result line. */
enum class CoreOwnerOutcome { RECORDED, ALREADY_RECORDED, DECLINED, NOTHING_WAITING }

/** The core's receipt for an owner consent answer. */
sealed interface CoreOwnerAnswer {
    data class Answered(val outcome: CoreOwnerOutcome) : CoreOwnerAnswer
    data class Failed(val failure: CoreResult.Failure) : CoreOwnerAnswer
}

sealed interface CoreResult {
    data object Success : CoreResult
    data class Failure(val kind: CoreErrorKind, val message: String) : CoreResult
}

enum class CoreErrorKind {
    ENGINE_NOT_LINKED,
    FEATURE_NOT_LINKED,
    INVALID_INPUT,
    INTERNAL,
    UNKNOWN_DEVICE, DENIED, UNREACHABLE, NETWORK, PARTIAL, NO_IDENTITY, LOCAL_RESOURCE, CANCELLED,
}

/**
 * The one honest line for a typed failure. A timeout or a connection
 * failure is its own message: it never claims the code was mistyped,
 * already used or expired, because the other side said none of those.
 * Every other kind keeps the core's own words: a refusal, a bad input or
 * a missing device is a fact the core typed, and only it may say so.
 * [nothingHappened] ends the sentence: what this attempt did not do.
 */
internal fun honestFailureLine(failure: CoreResult.Failure, nothingHappened: String): String =
    when (failure.kind) {
        CoreErrorKind.UNREACHABLE, CoreErrorKind.NETWORK ->
            "The other device did not answer in time. ${nothingHappened.trimEnd('.')}. Check that it is on and online, then try again."
        else -> failure.message
    }

/** A join's owner question still waiting, with the join it belongs to. */
data class CorePendingConsent(val devicePub: String, val question: String)

/** Mirror of the core's `Membership`: what this device is part of, from its own stores. */
enum class CoreMembership { NONE, JOINED, MEMBER }

/** Whether this phone is set up: an owner identity, a membership, or devices it knows. Pure. */
internal fun identityLoadedFrom(fingerprint: String?, membership: CoreMembership, hasDevices: Boolean): Boolean =
    fingerprint != null || membership != CoreMembership.NONE || hasDevices
