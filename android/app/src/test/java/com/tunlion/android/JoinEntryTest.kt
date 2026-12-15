package com.tunlion.android

import com.tunlion.android.JoinEntry.Input
import com.tunlion.android.JoinEntry.Paste
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class JoinEntryTest {
    /** crates/filament-pair/tests/code-input-cases.txt, verbatim: the phone cleans a code as the core does. */
    private val golden = listOf(
        "Brave Otter 3141" to "brave-otter-3141",
        "---BRAVE___otter!!!3141---" to "brave-otter-3141",
        "brave@@@otter###3141" to "brave-otter-3141",
        "café otter 3141" to "caf-otter-3141",
        "İotter___brave-3141" to "i-otter-brave-3141",
        "🦦brave🦦otter🦦3141🦦" to "brave-otter-3141",
        "  brave   otter  3141  " to "brave-otter-3141",
    )

    // A real token's shape: base58 of 24 bytes after the prefix (AuthKeyToken::encode).
    private val key = "tlk_" + base58(ByteArray(24) { (it * 37 + 11).toByte() })

    @Test fun cleanupMatchesTheCoreGoldenCases() {
        for ((raw, expected) in golden) {
            assertEquals(raw, expected, JoinEntry.canonical(raw))
            // Idempotent: cleaning a clean code changes nothing.
            assertEquals(expected, JoinEntry.canonical(expected))
        }
        assertEquals("brave-", JoinEntry.format("brave!!!"))
        assertEquals("brave-otter-", JoinEntry.format("Brave otter "))
        assertEquals("", JoinEntry.format("   "))
    }

    @Test fun typingKeepsTheTrailingDashSoTheNextWordIsExpected() {
        assertEquals("brave-", JoinEntry.format("brave "))
        assertEquals("brave-otter-3", JoinEntry.format("brave-otter-3"))
        assertEquals("brave-otter", JoinEntry.canonical("brave-otter-"))
    }

    @Test fun aPairingCodeIsWordsThenFourDigits() {
        assertEquals(Input.PairingCode("brave-otter-3141"), JoinEntry.classify("Brave Otter 3141"))
        assertEquals(Input.PairingCode("brave-otter-ruby-3141"), JoinEntry.classify("brave-otter-ruby-3141"))
        assertTrue(isPairingCode("brave-otter-3141"))
        assertFalse(isPairingCode("brave-3141"))
        assertFalse(isPairingCode("brave-otter-31415"))
        // The kind is JoinInput's, after the core's cleanup: a messy paste still routes as a code.
        assertEquals(JoinRoute.CODE, joinRoute(joinText(JoinEntry.canonical("brave@@@otter###3141")), codeSupported = true))
    }

    @Test fun aThreeDigitCodeIsAFileCodeNotAJoin() {
        assertEquals(Input.FileCode("brave-otter-314"), JoinEntry.classify("brave otter 314"))
        // Two digits is a file code shape too (the CLI's regex_lite_code); the hint says keep going if it has four.
        assertEquals(Input.FileCode("brave-otter-31"), JoinEntry.classify("brave-otter-31"))
    }

    @Test fun partialInputSteersLikeTheCli() {
        assertEquals(Input.Empty, JoinEntry.classify(""))
        assertEquals(Input.Empty, JoinEntry.classify("  !!  "))
        assertEquals(Input.Partial(JoinStrings.KEEP_GOING), JoinEntry.classify("brave"))
        assertEquals(Input.Partial(JoinStrings.ADD_WORDS), JoinEntry.classify("3141"))
        assertEquals(Input.Partial(JoinStrings.ENDS_IN_NUMBER), JoinEntry.classify("brave-otter"))
        assertEquals(Input.Partial(JoinStrings.NUMBER_SHORT), JoinEntry.classify("brave-otter-3"))
        assertEquals(Input.Partial(JoinStrings.NUMBER_SHORT), JoinEntry.classify("brave-otter-ruby-31"))
        assertEquals(Input.Partial(JoinStrings.NUMBER_TOO_LONG), JoinEntry.classify("brave-otter-31415"))
        assertEquals(Input.Partial(JoinStrings.TOO_LONG), JoinEntry.classify("a".repeat(49)))
    }

    @Test fun anInvitationIsHeldWholeAndNeverCleaned() {
        val text = "filament-invite:v2:AbC+/=="
        assertEquals(Input.Invitation(text), JoinEntry.classify("  $text\n"))
        assertTrue(JoinEntry.isSecret(text))
        assertEquals(JoinStrings.invitationHeld(text.length), JoinEntry.heldLabel(" $text "))
    }

    @Test fun aJoinKeyIsRecognisedByItsShape() {
        assertTrue(JoinEntry.isJoinKey(key))
        assertEquals(Input.JoinKey(key), JoinEntry.classify(key))
        assertEquals(JoinStrings.keyHeld(key.length), JoinEntry.heldLabel(key))
        // Cut off, or not base58: not a key yet, and the hint says so.
        assertEquals(Input.Partial(JoinStrings.KEY_CUT), JoinEntry.classify(key.dropLast(6)))
        assertEquals(Input.Partial(JoinStrings.KEY_CUT), JoinEntry.classify("tlk_0OIl"))
        assertEquals(Input.Partial(JoinStrings.KEY_CUT), JoinEntry.classify("tlk_"))
    }

    @Test fun base58LengthMatchesTheEncoder() {
        assertEquals(24, JoinEntry.base58Length(base58(ByteArray(24) { 0xff.toByte() })))
        assertEquals(24, JoinEntry.base58Length(base58(ByteArray(24))))
        assertEquals(3, JoinEntry.base58Length(base58(byteArrayOf(0, 0, 1))))
        assertEquals(-1, JoinEntry.base58Length("0"))
        assertEquals(-1, JoinEntry.base58Length(""))
    }

    @Test fun pasteFillsOnlyWhatTheFieldTakes() {
        assertEquals(Paste.Fill("brave-otter-3141"), JoinEntry.paste("  Brave Otter 3141\n"))
        assertEquals(Paste.Fill("brave-otter-314"), JoinEntry.paste("brave-otter-314"))
        assertEquals(Paste.Fill("filament-invite:v2:xyz"), JoinEntry.paste("\nfilament-invite:v2:xyz\n"))
        assertEquals(Paste.Fill(key), JoinEntry.paste(" $key "))
        assertEquals(Paste.Refuse(JoinStrings.KEY_CUT), JoinEntry.paste(key.dropLast(3)))
        assertEquals(Paste.Refuse(JoinStrings.CLIP_EMPTY), JoinEntry.paste(null))
        assertEquals(Paste.Refuse(JoinStrings.CLIP_EMPTY), JoinEntry.paste("   "))
        assertEquals(Paste.Refuse(JoinStrings.CLIP_NOT_CODE), JoinEntry.paste("https://example.com/some/page"))
        assertEquals(Paste.Refuse(JoinStrings.CLIP_NOT_CODE), JoinEntry.paste("see you at 5"))
        assertEquals(Paste.Refuse(JoinStrings.CLIP_NOT_CODE), JoinEntry.paste("x".repeat(200)))
    }

    @Test fun aJoinLinkFeedsTheSameCodePathAsTypedWords() {
        // The QR ruling: https://tunlion.net/j#<code>, code in the fragment.
        val link = "https://tunlion.net/j#brave-otter-3141"
        assertEquals("brave-otter-3141", JoinEntry.linkCode(link))
        assertEquals(Input.PairingCode("brave-otter-3141"), JoinEntry.classify(link))
        assertEquals(Paste.Fill("brave-otter-3141"), JoinEntry.paste(link))
        assertEquals("brave-otter-3141", JoinEntry.linkCode("  $link\n"))
        // Anything else is not a join link.
        assertEquals(null, JoinEntry.linkCode("http://tunlion.net/j#brave-otter-3141"))
        assertEquals(null, JoinEntry.linkCode("https://example.com/j#brave-otter-3141"))
        assertEquals(null, JoinEntry.linkCode("https://tunlion.net/j"))
        assertEquals(null, JoinEntry.linkCode("https://tunlion.net/j#"))
        assertEquals(null, JoinEntry.linkCode("brave-otter-3141"))
    }

    @Test fun piecesDrawWordsAndTheNumber() {
        assertEquals(listOf(JoinEntry.Piece("brave", false), JoinEntry.Piece("otter", false), JoinEntry.Piece("31", true)),
            JoinEntry.pieces("brave-otter-31"))
        assertEquals(listOf(JoinEntry.Piece("brave", false), JoinEntry.Piece("", false)), JoinEntry.pieces("brave-"))
        assertEquals(emptyList<JoinEntry.Piece>(), JoinEntry.pieces(""))
    }

    @Test fun capabilitiesUseTheGlossary() {
        assertEquals("send files", capabilityWords("inbox"))
        assertEquals("open folders", capabilityWords("mount"))
        assertEquals("open a shell", capabilityWords("shell"))
        assertEquals("route:10.0.0.0/8", capabilityWords("route:10.0.0.0/8"))
    }

    /** Product text: no dash used as punctuation, sentence case, no em or en dash anywhere. */
    @Test fun joinAndConnectStringsHaveNoDashPunctuation() {
        val strings = listOf(JoinStrings, ConnectStrings).flatMap { table ->
            table.javaClass.declaredFields.filter { it.type == String::class.java }.map { it.isAccessible = true; it.get(table) as String }
        } + listOf(JoinStrings.invitationHeld(10), JoinStrings.keyHeld(10), JoinStrings.invitationFile(10),
            JoinStrings.invites("Ada"), JoinStrings.asTemporary("18:00"), JoinStrings.ended("18:00", "Ada"))
        for (s in strings) {
            assertFalse(s, s.contains('—') || s.contains('–') || s.contains(" - "))
        }
    }

    private fun base58(input: ByteArray): String {
        val alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
        var n = java.math.BigInteger(1, input)
        val out = StringBuilder()
        val b58 = java.math.BigInteger.valueOf(58)
        while (n.signum() > 0) { val (q, r) = n.divideAndRemainder(b58); out.append(alphabet[r.toInt()]); n = q }
        input.takeWhile { it == 0.toByte() }.forEach { _ -> out.append('1') }
        return out.reverse().toString()
    }
}
