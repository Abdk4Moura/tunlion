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
    /** Every invitation starts with this (filament-cap INVITE_PREFIX; JoinInput's). */
    const val INVITE_PREFIX = com.tunlion.android.INVITE_PREFIX

    /** `norm_code` caps a code at 48 characters; anything longer is not a code. */
    const val MAX_CODE = 48

    /** Pairing codes end in four digits (`mint_pair_nameplate`); file codes in three. */
    const val PAIR_DIGITS = 4

    /** The example every surface uses (CLI steer line, join help). */
    const val EXAMPLE = "brave-otter-3141"

    /**
     * Cleanup while typing or pasting (filament-pair `format_code_input`):
     * lowercase, letters and digits kept, anything else separates words, one
     * dash at a time, never a leading dash. A trailing dash stays, so the
     * person sees the next word is expected.
     */
    fun format(raw: String): String {
        val out = StringBuilder(raw.length)
        for (ch in raw.lowercase(Locale.ROOT)) {
            if (ch in 'a'..'z' || ch in '0'..'9') out.append(ch)
            else if (out.isNotEmpty() && out.last() != '-') out.append('-')
        }
        return out.toString()
    }

    /** The code as it is sent: [format] without the trailing dash (`canonical_code_input`). */
    fun canonical(raw: String): String = format(raw).trimEnd('-')

    /** Every join key starts with this (filament-peerloop TLK_PREFIX): base58 of 24 bytes after it. */
    const val KEY_PREFIX = AUTH_KEY_PREFIX

    fun isInvitation(raw: String): Boolean = raw.trimStart().startsWith(INVITE_PREFIX)

    /** The join link every QR carries: `https://tunlion.net/j#<code>`, the code in the fragment. */
    const val JOIN_LINK_PREFIX = "https://tunlion.net/j#"

    /**
     * The code inside a join link, cleaned as typed words are, or null when
     * [raw] is not one. The fragment is the code alone: no path, query or
     * second fragment may follow it.
     */
    fun linkCode(raw: String): String? {
        val t = raw.trim()
        if (!t.startsWith(JOIN_LINK_PREFIX)) return null
        val fragment = t.removePrefix(JOIN_LINK_PREFIX)
        if (fragment.isEmpty() || fragment.any { it == '/' || it == '?' || it == '#' || it.isWhitespace() }) return null
        return canonical(fragment).takeIf { it.isNotEmpty() }
    }

    /** Text that is secret material, held whole and never drawn: an invitation or a join key. */
    fun isSecret(raw: String): Boolean = raw.trimStart().let { it.startsWith(INVITE_PREFIX) || it.startsWith(KEY_PREFIX) }

    private const val B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

    /** Bytes a base58 body decodes to, or -1 when a character is not base58 (`b58_decode`). */
    fun base58Length(body: String): Int {
        if (body.isEmpty()) return -1
        val zeros = body.takeWhile { it == '1' }.length
        val bytes = ArrayList<Int>()
        for (ch in body) {
            var carry = B58.indexOf(ch)
            if (carry < 0) return -1
            for (i in bytes.indices) { carry += bytes[i] * 58; bytes[i] = carry and 0xff; carry = carry shr 8 }
            while (carry > 0) { bytes.add(carry and 0xff); carry = carry shr 8 }
        }
        return zeros + bytes.size
    }

    /** `AuthKeyToken::parse`: the prefix, then base58 of exactly 24 bytes (an 8 byte id and a 16 byte secret). */
    fun isJoinKey(text: String): Boolean {
        val t = text.trim()
        return t.startsWith(KEY_PREFIX) && base58Length(t.removePrefix(KEY_PREFIX)) == 24
    }

    /** What the input is, decided the way `classify_join_input` decides it. */
    sealed interface Input {
        data object Empty : Input
        data class Invitation(val text: String) : Input
        data class JoinKey(val token: String) : Input
        data class PairingCode(val code: String) : Input
        data class FileCode(val code: String) : Input
        /** Not a whole code yet; [hint] says what is missing. */
        data class Partial(val hint: String) : Input
    }

    /**
     * What the input is. The kind is [joinText]'s (the routing [joinRoute] acts on), decided on
     * the cleaned code so a pasted "Brave Otter 3141" routes as the core would read it; this adds
     * only what the field draws: the cleaned code, a key cut short, and the hint while typing.
     */
    fun classify(raw: String): Input {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return Input.Empty
        // A join link is the code it carries: classify the fragment exactly
        // as if the words had been typed.
        linkCode(trimmed)?.let { return classify(it) }
        val code = if (isSecret(trimmed)) trimmed else canonical(trimmed)
        if (code.isEmpty()) return Input.Empty
        return when (joinText(code)) {
            JoinText.INVITATION -> Input.Invitation(trimmed)
            JoinText.AUTH_KEY -> if (isJoinKey(trimmed)) Input.JoinKey(trimmed) else Input.Partial(JoinStrings.KEY_CUT)
            JoinText.PAIRING_CODE -> Input.PairingCode(code)
            JoinText.TRANSFER_CODE -> Input.FileCode(code)
            JoinText.UNKNOWN -> if (code.length > MAX_CODE) Input.Partial(JoinStrings.TOO_LONG) else Input.Partial(partialHint(code))
        }
    }

    /** The CLI's claim steer (codeentry.rs `judge`, Claim), in the app's sentence case. */
    private fun partialHint(code: String): String {
        val parts = code.split('-')
        val last = parts.last()
        val digits = last.isNotEmpty() && last.all { it in '0'..'9' }
        return when {
            parts.size == 1 && digits -> JoinStrings.ADD_WORDS
            parts.size == 1 -> JoinStrings.KEEP_GOING
            digits && last.length > PAIR_DIGITS -> JoinStrings.NUMBER_TOO_LONG
            digits -> JoinStrings.NUMBER_SHORT
            parts.size < 3 || !digits -> JoinStrings.ENDS_IN_NUMBER
            else -> JoinStrings.KEEP_GOING
        }
    }

    /** How the field draws a code: one chip per group, the last group a row of digit slots once it is a number. */
    data class Piece(val text: String, val number: Boolean)

    fun pieces(display: String): List<Piece> {
        if (display.isEmpty()) return emptyList()
        return display.split('-').map { part -> Piece(part, part.isNotEmpty() && part.all { it in '0'..'9' }) }
    }

    /** One line for secret material held in the field: what it is and its length, never its text (the CLI hides it too). */
    fun heldLabel(text: String) = text.trim().let {
        if (it.startsWith(KEY_PREFIX)) JoinStrings.keyHeld(it.length) else JoinStrings.invitationHeld(it.length)
    }

    /** What a paste does: fill the field, or refuse with the reason (nothing is pasted). */
    sealed interface Paste {
        data class Fill(val value: String) : Paste
        data class Refuse(val reason: String) : Paste
    }

    fun paste(clip: String?): Paste {
        val text = clip?.trim().orEmpty()
        if (text.isEmpty()) return Paste.Refuse(JoinStrings.CLIP_EMPTY)
        if (text.startsWith(INVITE_PREFIX)) return Paste.Fill(text)
        if (text.startsWith(KEY_PREFIX)) return if (isJoinKey(text)) Paste.Fill(text) else Paste.Refuse(JoinStrings.KEY_CUT)
        linkCode(text)?.let { return Paste.Fill(it) }
        // A code is short; a long paste that is not an invitation is something else (a link, a note).
        if (text.length > MAX_CODE + 16) return Paste.Refuse(JoinStrings.CLIP_NOT_CODE)
        val code = canonical(text)
        return when (joinText(code)) {
            JoinText.PAIRING_CODE, JoinText.TRANSFER_CODE -> Paste.Fill(code)
            else -> Paste.Refuse(JoinStrings.CLIP_NOT_CODE)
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
    const val KEEP_GOING = "Keep going: a code is words, then a 4 digit number"
    const val ADD_WORDS = "Add the words before the number"
    const val ENDS_IN_NUMBER = "Keep going: a code ends in a 4 digit number"
    const val NUMBER_SHORT = "Keep going: the number has 4 digits"
    const val NUMBER_TOO_LONG = "The number has 4 digits. Check the last part."
    const val TOO_LONG = "That's longer than any code. Check what you typed."
    const val READY = "Looks like a pairing code. Join when you're ready."
    const val READY_NO_CODE_JOIN = "Looks like a pairing code, but this version can't join with one yet. Paste the invitation or choose its file."
    const val FILE_CODE = "Keep going if yours has 4 digits. With 3, it looks like a code for receiving a file."
    const val RECEIVE_FILE = "Receive the file"
    const val INVITATION_READY = "Looks like an invitation. Its details are below."
    const val INVITATION_OFF = "Invitations can't be opened in this version. Nothing is read or joined."
    const val KEY_READY = "Looks like a join key. This phone joins with only what the key allows."
    const val KEY_OFF = "Looks like a join key, but this version can't join with one yet. Nothing was joined."
    const val KEY_CUT = "That join key looks cut off. Paste all of it."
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
    const val JOIN_AS = "Join as"
    const val SET_BY_INVITATION = "Join as, set by the invitation"
    const val AS_MINE = "One of my devices"
    const val AS_MINE_SUB = "It stays, and your other devices treat it as yours."
    const val AS_TEMP = "Temporary"
    const val AS_TEMP_SUB = "It gets only what was shared with this key, and leaves when it ends."
    const val WAITING_TITLE = "Waiting for your approval"
    const val WAITING_SUB = "This phone becomes one of your devices once you approve it with your owner key."
    const val WAITING_NOTE = "This phone is a temporary member until then. You can leave this screen: the approval reaches it when you give it."
    const val WAITING_ENDED = "Not one of your devices"
    const val WAITING_OFF = "This phone is off, so the approval can't reach it. Make it available, then approve it on your device."
    const val MAKE_AVAILABLE = "Make this phone available"
    const val THIS_PHONE = "This phone's key"
    fun numberSpoken(n: Int) = "Number $n"
    fun homeWaiting(n: Int) = if (n > 0) "Approve this phone on one of your devices with the number $n." else "Approve this phone on one of your devices."
    fun askEnds(whenText: String) = "Ask ends $whenText"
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
