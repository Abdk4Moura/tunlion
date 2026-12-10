package com.tunlion.android

/**
 * What this phone is among the owner's devices, from the core's two reads:
 * the identity snapshot (a phrase-made owner identity has a fingerprint) and
 * the owner-key state (a chip key that is a live owner credential in this
 * phone's mesh store is READY). A phone that joined through another device has
 * no owner fingerprint, but it can still hold a chip owner key.
 */
enum class PhoneRole {
    /** Not read yet. Nothing about owner keys is said. */
    LOADING,
    /** No identity yet: the first-run screens. */
    FRESH,
    /** Joined through another device, no owner key that counts here. */
    JOINED,
    /** Joined through another device, and its security chip holds a live owner key. */
    JOINED_OWNER_KEY,
    /** The owner identity was made (or restored) on this phone. */
    OWNER,
}

/**
 * [ownerKey] null means the core has not answered yet: a joined phone is then
 * LOADING, never reported as holding no key before the core says so.
 */
internal fun phoneRole(status: CoreStatus, ownerKey: CoreOwnerKeyState?): PhoneRole = when (status.identityState) {
    CoreIdentityState.LOADING -> PhoneRole.LOADING
    CoreIdentityState.BLANK -> PhoneRole.FRESH
    CoreIdentityState.LOCAL -> PhoneRole.OWNER
    CoreIdentityState.JOINED -> when (ownerKey) {
        null -> PhoneRole.LOADING
        CoreOwnerKeyState.READY -> PhoneRole.JOINED_OWNER_KEY
        else -> PhoneRole.JOINED
    }
}

/** Every string that says where this phone stands, one table. */
internal object RoleStrings {
    const val JOINED_NO_KEY = "This phone joined through another device. It holds no owner key."
    const val JOINED_KEY = "This phone joined through another device. Its security chip holds an owner key, so it can approve your devices."
    const val JOINED_KEY_NOT_COUNTING = "This phone joined through another device. Its owner key doesn't count now."
    const val JOINED_OTHER_KEY = "This phone joined through another device. An owner key is recorded on it that this app can't use."

    const val SETTING_OWNER = "Owner identity on this phone"
    const val SETTING_JOINED_KEY = "Joined; owner key in this phone's chip"
    const val SETTING_JOINED = "Joined; no owner key on this phone"
    const val SETTING_BLANK = "Not set up"
    const val SETTING_LOADING = "Not read yet"
}

/** Home's one line under the hero, or null when there is nothing to say. */
internal fun homeRoleLine(role: PhoneRole, ownerKey: CoreOwnerKeyState?): String? = when (role) {
    PhoneRole.JOINED_OWNER_KEY -> RoleStrings.JOINED_KEY
    PhoneRole.JOINED -> when (ownerKey) {
        CoreOwnerKeyState.NOT_COUNTING -> RoleStrings.JOINED_KEY_NOT_COUNTING
        CoreOwnerKeyState.OTHER_KEY_HERE -> RoleStrings.JOINED_OTHER_KEY
        else -> RoleStrings.JOINED_NO_KEY
    }
    PhoneRole.LOADING, PhoneRole.FRESH, PhoneRole.OWNER -> null
}

/** Settings > This phone > Identity. */
internal fun identitySetting(role: PhoneRole): String = when (role) {
    PhoneRole.OWNER -> RoleStrings.SETTING_OWNER
    PhoneRole.JOINED_OWNER_KEY -> RoleStrings.SETTING_JOINED_KEY
    PhoneRole.JOINED -> RoleStrings.SETTING_JOINED
    PhoneRole.FRESH -> RoleStrings.SETTING_BLANK
    PhoneRole.LOADING -> RoleStrings.SETTING_LOADING
}

/**
 * What the "Another device joins" panel offers. Making a code needs the owner
 * identity and the core's code surface linked ([TunlionCore.canInvite]).
 * A chip owner key approves a device's ask; it can't sign an invitation.
 */
enum class IncomingOffer {
    /** The three intents: one of my devices, a person, an unattended device. */
    MAKE_CODES,
    /** Owner identity here, but this build can't make codes: the command elsewhere. */
    OWNER_NO_CODES,
    /** Approves asks with the chip key; codes are made elsewhere. */
    APPROVE,
    /** Joined, no key, but one can be set up here: offer it, and the command elsewhere. */
    SET_UP_KEY,
    /** Joined, nothing it can do here: say why, and the command elsewhere. */
    ELSEWHERE,
    /** Not set up: set up this phone, or join below. */
    SET_UP_PHONE,
    /** Not read yet. */
    LOADING,
}

internal fun incomingOffer(role: PhoneRole, ownerKey: CoreOwnerKeyState?, canInvite: Boolean): IncomingOffer = when (role) {
    PhoneRole.LOADING -> IncomingOffer.LOADING
    PhoneRole.FRESH -> IncomingOffer.SET_UP_PHONE
    PhoneRole.OWNER -> if (canInvite) IncomingOffer.MAKE_CODES else IncomingOffer.OWNER_NO_CODES
    PhoneRole.JOINED_OWNER_KEY -> IncomingOffer.APPROVE
    PhoneRole.JOINED -> if (ownerKey == CoreOwnerKeyState.NOT_SET_UP) IncomingOffer.SET_UP_KEY else IncomingOffer.ELSEWHERE
}
