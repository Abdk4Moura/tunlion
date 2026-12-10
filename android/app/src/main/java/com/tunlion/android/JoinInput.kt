package com.tunlion.android

/**
 * What was typed or pasted into the one join field, for routing only: the core still
 * decides whether an invitation is one, and every join goes through the core. The rules
 * mirror the CLI's accept entry (cli identity_flow `classify_join_input`, `up --join-key`):
 * an invitation by its prefix first, then a `tlk_` join key, then the code shapes after the
 * same normalisation as `filament_pair::norm_code`.
 */
internal enum class JoinText {
    /** Invitation text, including a join key made with "Make a join key" (a signed invitation). */
    INVITATION,
    /** A pairing code such as brave-otter-3141 (the code ceremony). */
    PAIRING_CODE,
    /** A `tlk_` join key from `tunlion join-key create`. */
    AUTH_KEY,
    /** A one-time transfer code: that receives files, it does not join. */
    TRANSFER_CODE,
    /** None of those: the core's invitation preview says what is wrong. */
    UNKNOWN,
}

internal const val INVITE_PREFIX = "filament-invite:"
internal const val AUTH_KEY_PREFIX = "tlk_"

/** `filament_pair::norm_code`: trimmed, lower case, each run of whitespace one dash. */
internal fun normCode(raw: String): String = raw.trim().lowercase().replace(Regex("\\s+"), "-")

internal fun joinText(raw: String): JoinText {
    val t = raw.trim()
    if (t.isEmpty()) return JoinText.UNKNOWN
    if (t.startsWith(INVITE_PREFIX)) return JoinText.INVITATION
    if (t.startsWith(AUTH_KEY_PREFIX)) return JoinText.AUTH_KEY
    val code = normCode(t).trim('-')
    if (isPairingCode(code)) return JoinText.PAIRING_CODE
    if (isTransferCode(code)) return JoinText.TRANSFER_CODE
    return JoinText.UNKNOWN
}

/** The CLI's `token_is_pairing_code`: 3+ dash-separated parts, the last 4 digits, letters, digits and dashes only. */
internal fun isPairingCode(code: String): Boolean {
    val parts = code.split('-')
    return !code.startsWith('-') && parts.size >= 3 &&
        parts.last().let { it.length == 4 && it.all(Char::isDigit) } &&
        code.all { (it in 'a'..'z') || (it in 'A'..'Z') || it.isDigit() || it == '-' }
}

/** The CLI's `regex_lite_code` with a short number: word-word-NN(N), a one-time transfer code. */
internal fun isTransferCode(code: String): Boolean {
    val parts = code.split('-')
    return parts.size == 3 && parts[0].isNotEmpty() && parts[1].isNotEmpty() &&
        parts[0].all { it in 'a'..'z' } && parts[1].all { it in 'a'..'z' } &&
        parts[2].length in 2..3 && parts[2].all(Char::isDigit)
}

/** Where "Join" sends what was typed. Pure, so the routing is unit-tested. */
internal enum class JoinRoute { CODE, KEY, INVITATION_REVIEW, CODE_NOT_YET, TRANSFER }

internal fun joinRoute(kind: JoinText, codeSupported: Boolean): JoinRoute = when (kind) {
    JoinText.PAIRING_CODE -> if (codeSupported) JoinRoute.CODE else JoinRoute.CODE_NOT_YET
    JoinText.AUTH_KEY -> JoinRoute.KEY
    JoinText.TRANSFER_CODE -> JoinRoute.TRANSFER
    JoinText.INVITATION, JoinText.UNKNOWN -> JoinRoute.INVITATION_REVIEW
}

/** Lines for the inputs this phone can't join with yet (design to finalise the wording). */
internal object JoinTextStrings {
    const val CODE_NOT_YET = "This phone can't join with a pairing code yet. Ask for an invitation instead: on the other device, run tunlion add --for device and paste what it prints here."
    const val TRANSFER = "That is a code for receiving files, not for joining. Use Files, then Receive with a code."
}
