package com.tunlion.android

/** The core's signed requests, networks and router facts, and what each screen does with them. */
enum class CorePhoneRequestKind { NETWORK, EXIT, ACCESS }

data class CorePhoneLength(val value: String, val label: String, val sentence: String)

data class CorePhoneRequest(
    val id: String, val kind: CorePhoneRequestKind, val title: String, val asker: String, val askerKind: String,
    val askedAt: Long, val warning: String?, val lengths: List<CorePhoneLength>, val defaultLength: String?,
    val canApprove: Boolean, val canDecline: Boolean, val cannotLine: String?,
)

enum class CoreNetworkState { IN_USE, GRANTED, ASKED, NOT_GRANTED }

data class CorePhoneNetwork(val routerKey: String, val router: String, val cidr: String, val state: CoreNetworkState)

data class CoreRouterUser(val who: String, val grantId: String)

data class CoreRouterNetwork(val cidr: String, val users: List<CoreRouterUser>)

data class CoreGrantChoice(val verb: String, val label: String, val exit: Boolean)

data class CoreRouterPage(
    val key: String, val name: String, val forwards: Boolean, val networks: List<CoreRouterNetwork>,
    val exitUsers: List<CoreRouterUser>, val choices: List<CoreGrantChoice>,
)

internal object PhoneStrings {
    const val APPROVALS = "Owner approval"
    const val APPROVALS_SUB = "Asks from other devices. Each shows exactly what your fingerprint signs."
    const val NETWORK_LABEL = "Network request"
    const val EXIT_LABEL = "Exit node request"
    const val ACCESS_LABEL = "Access request"
    const val SIGNING = "What you are signing"
    const val PICK_LENGTH = "Pick how long first."
    const val CONFIRM = "Confirm with fingerprint"
    const val ALLOW_EXIT = "Allow with fingerprint"
    const val KEEP_OFF = "No, keep off"
    const val DECLINE = "Decline"
    const val NOTHING_WAITING = "Nothing is waiting."
}

/** One button of a card: [approve] is the answer it gives, a disabled one gives none. */
data class CardButton(val text: String, val approve: Boolean, val enabled: Boolean = true)

/** A request card as drawn: [primary] is the highlighted default. */
data class RequestCard(
    val label: String, val signing: String, val length: String?, val picker: List<CorePhoneLength>,
    val primary: CardButton?, val secondary: CardButton?, val warning: String?, val cannot: String?,
)

internal fun requestCard(r: CorePhoneRequest, chosen: String?): RequestCard {
    val length = chosen ?: r.defaultLength
    val signs = r.lengths.firstOrNull { it.value == length }?.sentence
    val exit = r.kind == CorePhoneRequestKind.EXIT
    val approve = CardButton(if (exit) PhoneStrings.ALLOW_EXIT else PhoneStrings.CONFIRM, true, signs != null)
        .takeIf { r.canApprove }
    val decline = CardButton(if (exit) PhoneStrings.KEEP_OFF else PhoneStrings.DECLINE, false).takeIf { r.canDecline }
    return RequestCard(
        label = when (r.kind) {
            CorePhoneRequestKind.NETWORK -> PhoneStrings.NETWORK_LABEL
            CorePhoneRequestKind.EXIT -> PhoneStrings.EXIT_LABEL
            CorePhoneRequestKind.ACCESS -> PhoneStrings.ACCESS_LABEL
        },
        signing = signs ?: PhoneStrings.PICK_LENGTH,
        length = length,
        picker = if (r.defaultLength == null) r.lengths else emptyList(),
        // All internet traffic: the highlighted button keeps it off.
        primary = if (exit) decline else approve,
        secondary = if (exit) approve else decline,
        warning = r.warning,
        cannot = r.cannotLine,
    )
}

/** The paths of Let someone in. */
enum class LetInPath { OWN_DEVICE, NOBODY, PERSON, LATER }

/** What the person has filled on a path's page. */
data class LetInForm(
    val path: LetInPath, val canInvite: Boolean, val group: String = "", val temporary: Boolean = false,
    val many: Boolean = false, val length: Int = 0, val waiting: Int = 0,
)

/** What a path's button does. */
sealed interface LetInAction {
    /** Make a code on this phone, of this kind, usable this long. */
    data class Code(val kind: CoreInviteKind, val lengthSecs: Long?) : LetInAction
    /** A command for a computer: the phone cannot make this. */
    data class Command(val command: String) : LetInAction
    data object Requests : LetInAction
}

/** One path's preview sentence and the thing its button does, made together. [action] null: [line] says what is missing. */
data class LetInPlan(val line: String, val action: LetInAction?)

/** How long a person's code can be used, as (label, seconds; 0 is until midnight). */
internal val CODE_LENGTHS = listOf("1 hour" to 3_600L, "Today" to 0L, "7 days" to 604_800L, "30 days" to 2_592_000L)

/** Join key lengths, as (label, `--expires`): the desktop's. */
internal val KEY_LENGTHS = listOf("1 day" to "1d", "7 days" to "7d", "30 days" to "30d", "90 days" to "90d")

/** A group name the core takes and a shell pastes as one word. */
private val GROUP_NAME = Regex("[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}")

internal fun letInPlan(f: LetInForm): LetInPlan = when (f.path) {
    LetInPath.OWN_DEVICE ->
        if (f.canInvite) LetInPlan(
            "Makes a short code on this phone. The new device joins as yours only after you check its name and key and say yes.",
            LetInAction.Code(CoreInviteKind.OWN_DEVICE, null))
        else LetInPlan("This phone can't make this code. On the device you set up first, run the command below.",
            LetInAction.Command("tunlion add"))
    LetInPath.NOBODY -> {
        val group = f.group.trim()
        if (!GROUP_NAME.matches(group)) LetInPlan("Name the group the devices join: one word, such as ci.", null)
        else {
            val (label, expires) = KEY_LENGTHS.getOrElse(f.length) { KEY_LENGTHS[2] }
            val who = if (f.many) "Any number of devices" else "One device"
            val stay = when {
                f.temporary -> "each is removed when it ends"
                f.many -> "each stays until you remove it"
                else -> "it stays until you remove it"
            }
            LetInPlan(
                "$who can join group $group with this key for $label; $stay. It can send files, nothing more, unless you grant it. " +
                    "A join key is made on a computer: run the command below there. The key is shown once.",
                LetInAction.Command("tunlion join-key create --group $group --expires $expires" +
                    (if (f.many) " --reusable" else "") + (if (f.temporary) " --ephemeral" else "")))
        }
    }
    LetInPath.PERSON ->
        if (f.canInvite) {
            val (label, secs) = CODE_LENGTHS.getOrElse(f.length) { CODE_LENGTHS[0] }
            val works = if (secs == 0L) "until midnight tonight" else "for $label"
            LetInPlan("Whoever uses this code can send files to this phone, nothing more. The code works $works.",
                LetInAction.Code(CoreInviteKind.PERSON, secs))
        } else LetInPlan("This phone can't make a code for a person. On a computer of yours, run the command below.",
            LetInAction.Command("tunlion add --for person"))
    LetInPath.LATER ->
        if (f.waiting == 0) LetInPlan("Nothing is waiting. When someone asks, the request shows here and on Home.", null)
        else LetInPlan(
            (if (f.waiting == 1) "1 request is waiting." else "${f.waiting} requests are waiting.") +
                " Nothing changes until you confirm one.",
            LetInAction.Requests)
}
