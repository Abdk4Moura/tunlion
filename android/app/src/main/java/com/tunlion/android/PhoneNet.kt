package com.tunlion.android

/** The core's signed requests, networks and router facts, and what each screen does with them. */
enum class CorePhoneRequestKind { NETWORK, EXIT, ACCESS }

/** The two answers to one question, worded and ordered by the core. */
data class CoreButtons(val yes: String, val no: String, val yesHighlighted: Boolean)

data class CorePhoneLength(val value: String, val label: String, val sentence: String)

data class CorePhoneRequest(
    val id: String, val kind: CorePhoneRequestKind, val title: String, val asker: String, val askerKind: String,
    val buttons: CoreButtons, val warning: String?, val lengths: List<CorePhoneLength>, val defaultLength: String?,
    val canApprove: Boolean, val canDecline: Boolean, val cannotLine: String?,
)

enum class CoreNetworkState { IN_USE, GRANTED, ASKED, NOT_GRANTED, REFUSED }

data class CorePhoneNetwork(val routerKey: String, val router: String, val cidr: String, val state: CoreNetworkState,
    /** Why this phone will not install it, in the core's words. */
    val refusal: String? = null)

data class CoreRouterUser(val who: String, val grantId: String)

data class CoreRouterNetwork(val cidr: String, val users: List<CoreRouterUser>)

data class CoreGrantChoice(val verb: String, val label: String, val buttons: CoreButtons)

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
    val yes = CardButton(r.buttons.yes, true, signs != null).takeIf { r.canApprove }
    val no = CardButton(r.buttons.no, false).takeIf { r.canDecline }
    return RequestCard(
        label = when (r.kind) {
            CorePhoneRequestKind.NETWORK -> PhoneStrings.NETWORK_LABEL
            CorePhoneRequestKind.EXIT -> PhoneStrings.EXIT_LABEL
            CorePhoneRequestKind.ACCESS -> PhoneStrings.ACCESS_LABEL
        },
        signing = signs ?: PhoneStrings.PICK_LENGTH,
        length = length,
        picker = if (r.defaultLength == null) r.lengths else emptyList(),
        primary = if (r.buttons.yesHighlighted) yes else no,
        secondary = if (r.buttons.yesHighlighted) no else yes,
        warning = r.warning,
        cannot = r.cannotLine,
    )
}

