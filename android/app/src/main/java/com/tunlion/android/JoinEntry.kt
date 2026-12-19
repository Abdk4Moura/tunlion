package com.tunlion.android

import java.util.Locale

/**
 * The join entry's rules, pure so a JVM test pins them: what a typed or
 * pasted text is (a pairing code, a file code, an invitation, or not yet
 * anything), how it is cleaned while typing, and the one hint line under the
 * field. They follow the CLI's accept entry (cli/src/codeentry.rs and
 * identity_flow.rs `classify_join_input`) so the phone and `tunlion join`
 * agree on every input, and the cleanup matches filament-pair's
 * `format_code_input` (its golden cases are in the test).
 */
internal object JoinEntry {
    /** The longest a typed code is allowed to be in the field (the core's cap plus room to type). */
    const val MAX_CODE = 48

    /** Pairing codes end in four digits; the field draws four slots. */
    const val PAIR_DIGITS = 4

    /** The example every surface uses (CLI steer line, join help). */
    const val EXAMPLE = "brave-otter-3141"

    /** What the input is, as the core says. Nothing here parses or judges it. */
    sealed interface Input {
        data object Empty : Input
        data class Invitation(val text: String) : Input
        data class JoinKey(val token: String) : Input
        data class PairingCode(val code: String) : Input
        data class FileCode(val code: String) : Input
        /** Not a whole code yet; [hint] is the core's steering line. */
        data class Partial(val hint: String, val problem: Boolean = false) : Input
    }

    fun classify(raw: String): Input {
        val v = uniffi.tunlion_core.classifyJoinText(raw)
        return when (v.kind) {
            uniffi.tunlion_core.JoinTextKind.EMPTY -> Input.Empty
            uniffi.tunlion_core.JoinTextKind.INVITATION -> Input.Invitation(v.text)
            uniffi.tunlion_core.JoinTextKind.JOIN_KEY -> Input.JoinKey(v.text)
            uniffi.tunlion_core.JoinTextKind.PAIRING_CODE -> Input.PairingCode(v.text)
            uniffi.tunlion_core.JoinTextKind.FILE_CODE -> Input.FileCode(v.text)
            uniffi.tunlion_core.JoinTextKind.PARTIAL -> Input.Partial(v.hint.orEmpty(), v.problem)
        }
    }

    /** The field's cleanup while typing or pasting, the core's. */
    fun format(raw: String): String = uniffi.tunlion_core.formatJoinText(raw)

    /** Secret material (an invitation or a join key) is held whole and never drawn. */
    fun isSecret(raw: String): Boolean = uniffi.tunlion_core.classifyJoinText(raw).secret

    fun isInvitation(raw: String): Boolean = classify(raw) is Input.Invitation

    /** How the field draws a code: one chip per group, the last group a row of digit slots once it is a number. */
    data class Piece(val text: String, val number: Boolean)

    fun pieces(display: String): List<Piece> {
        if (display.isEmpty()) return emptyList()
        return display.split('-').map { part -> Piece(part, part.isNotEmpty() && part.all { it in '0'..'9' }) }
    }

    /** One line for secret material held in the field: what it is and its length, never its text. */
    fun heldLabel(text: String) = text.trim().let {
        if (classify(it) is Input.Invitation) JoinStrings.invitationHeld(it.length) else JoinStrings.keyHeld(it.length)
    }

    /** What a paste does: fill the field, or refuse with the core's reason (nothing is pasted). */
    sealed interface Paste {
        data class Fill(val value: String) : Paste
        data class Refuse(val reason: String) : Paste
    }

    fun paste(clip: String?): Paste {
        val text = clip?.trim().orEmpty()
        if (text.isEmpty()) return Paste.Refuse(JoinStrings.CLIP_EMPTY)
        return when (val input = classify(text)) {
            is Input.Invitation -> Paste.Fill(input.text)
            is Input.JoinKey -> Paste.Fill(input.token)
            is Input.PairingCode -> Paste.Fill(input.code)
            is Input.FileCode -> Paste.Fill(input.code)
            is Input.Partial -> Paste.Refuse(if (isSecret(text)) input.hint else JoinStrings.CLIP_NOT_CODE)
            Input.Empty -> Paste.Refuse(JoinStrings.CLIP_NOT_CODE)
        }
    }
}

/** Every string of the join screens, one table. Sentence case, no dashes as punctuation. */
internal object JoinStrings {
    const val TITLE = "I have a code or an invitation"
    const val SUB = "Nothing is joined until you see who invited this phone and choose Join."
    const val FIELD = "Code, join key or invitation"
    const val FIELD_SPOKEN = "Code, join key or invitation. A code is two words and a number, like brave otter 3141."
    const val EMPTY_HINT = "A code like ${JoinEntry.EXAMPLE}, a join key, or an invitation"
    const val READY = "Looks like a pairing code. Join when you're ready."
    const val READY_NO_CODE_JOIN = "Looks like a pairing code, but this version can't join with one yet. Paste the invitation or choose its file."
    const val FILE_CODE = "Keep going if yours has 4 digits. With 3, it looks like a code for receiving a file."
    const val RECEIVE_FILE = "Receive the file"
    const val INVITATION_READY = "Looks like an invitation. Its details are below."
    const val INVITATION_OFF = "Invitations can't be opened in this version. Nothing is read or joined."
    const val KEY_READY = "Looks like a join key. This phone joins with only what the key allows."
    const val KEY_OFF = "Looks like a join key, but this version can't join with one yet. Nothing was joined."
    const val JOIN_KEY = "Join with this key"
    fun invitationHeld(chars: Int) = "Invitation, $chars characters"
    fun keyHeld(chars: Int) = "Join key, $chars characters"
    const val CLEAR = "Clear"
    const val PASTE = "Paste"
    const val PASTE_SUB = "from the clipboard"
    const val DETAILS = "Details"
    fun invitationFile(chars: Int) = "Invitation file, $chars characters"
    const val PASTE_SPOKEN = "Paste a code, a join key or an invitation"
    const val CLIP_EMPTY = "The clipboard has no text. Nothing was pasted."
    const val CLIP_NOT_CODE = "That isn't a code, a join key or an invitation. Nothing was pasted."
    const val JOIN_CODE = "Join with this code"
    const val OR = "or"
    const val FILE = "Choose an invitation file"
    const val FILE_AGAIN = "Choose another file"
    const val FILE_SUB = "Someone sent you an invitation as a file"
    const val QR = "Got a QR code? Scan it with your camera app, copy what it shows, then paste it here."
    const val READ_FAILED = "Couldn't read that file. Nothing was previewed or joined."
    const val READING = "Reading the invitation…"
    const val PREVIEW_FAILED = "That isn't an invitation this phone can open. Nothing was joined."
    fun invites(owner: String) = "$owner invites this phone"
    const val AS_OWN = "as one of their devices"
    const val AS_PERSON = "to share access with them"
    fun asTemporary(end: String) = "as a temporary device, until $end"
    const val AS_PAIRED = "as a paired device"
    const val AS_UNKNOWN = "It doesn't say how this phone joins"
    const val CAN = "Can"
    const val CAN_NOTHING = "Join, and nothing more"
    const val ENDS = "Invitation ends"
    const val OFFLINE = "Can be offline for"
    const val USES = "Can be used"
    fun ended(whenText: String, owner: String) = "This invitation ended $whenText. Ask $owner for a new one."
    const val SIGNED = "This is what the invitation asks for, as signed. Each device still decides what it allows."
    const val NAME = "This phone's name"
    const val DONE = "Done"
    const val JOIN = "Join"
}

/** A capability as the glossary says it (spec 6.1: send files, open folders, open a shell); unknown names as given. */
internal fun capabilityWords(capability: String): String = when (capability) {
    "transfer", "send", "inbox" -> "send files"
    "mount" -> "open folders"
    "shell" -> "open a shell"
    else -> capability
}
