package com.tunlion.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class KeyAttestationTest {
    private fun tlv(tag: ByteArray, value: ByteArray): ByteArray {
        val len = value.size
        val l = when {
            len < 0x80 -> byteArrayOf(len.toByte())
            len < 0x100 -> byteArrayOf(0x81.toByte(), len.toByte())
            else -> byteArrayOf(0x82.toByte(), (len shr 8).toByte(), len.toByte())
        }
        return tag + l + value
    }
    private fun int(tag: Int, v: Int) = tlv(byteArrayOf(tag.toByte()), byteArrayOf(v.toByte()))
    private fun seq(vararg parts: ByteArray) = tlv(byteArrayOf(0x30), parts.fold(ByteArray(0)) { a, b -> a + b })
    /** [n] EXPLICIT, context-specific constructed, high tag number form when n >= 31. */
    private fun explicit(n: Int, inner: ByteArray): ByteArray {
        val tag = if (n < 31) byteArrayOf((0xa0 or n).toByte()) else {
            val groups = ArrayList<Int>()
            var x = n
            do { groups.add(0, x and 0x7f); x = x shr 7 } while (x > 0)
            byteArrayOf(0xbf.toByte()) + groups.mapIndexed { i, g -> (if (i < groups.size - 1) g or 0x80 else g).toByte() }.toByteArray()
        }
        return tlv(tag, inner)
    }
    private fun nul() = byteArrayOf(0x05, 0x00)

    private fun extension(level: Int, challenge: ByteArray, hardware: ByteArray): ByteArray {
        val desc = seq(int(0x02, 100), int(0x0a, level), int(0x02, 100), int(0x0a, level),
            tlv(byteArrayOf(0x04), challenge), tlv(byteArrayOf(0x04), ByteArray(0)), seq(), hardware)
        return tlv(byteArrayOf(0x04), desc)
    }

    private val challenge = ByteArray(32) { it.toByte() }
    private fun rot(locked: Boolean, state: Int) = explicit(704, seq(tlv(byteArrayOf(0x04), ByteArray(32)),
        tlv(byteArrayOf(0x01), byteArrayOf(if (locked) 0xff.toByte() else 0)), int(0x0a, state), tlv(byteArrayOf(0x04), ByteArray(32))))
    private fun hw(vararg extra: ByteArray, auth: Int = 2, root: ByteArray = rot(true, 0)) =
        seq(explicit(2, int(0x02, 3)), *extra, explicit(504, int(0x02, auth)), explicit(702, int(0x02, 0)), root)
    private val goodHardware = hw()

    @Test fun strongbox_generated_ec_key_with_auth_is_hardware() {
        val d = KeyAttestation.parse(extension(2, challenge, goodHardware))
        assertEquals(KeyAttestation.Level.STRONGBOX, d.keyLevel)
        assertEquals(3L, d.hardware[2])
        assertEquals(0L, d.hardware[702])
        assertEquals(KeyAttestation.Verdict.Hardware(KeyAttestation.Level.STRONGBOX), KeyAttestation.judge(d, challenge))
    }

    @Test fun tee_is_hardware_too() {
        val d = KeyAttestation.parse(extension(1, challenge, goodHardware))
        assertEquals(KeyAttestation.Verdict.Hardware(KeyAttestation.Level.TEE), KeyAttestation.judge(d, challenge))
    }

    @Test fun software_another_challenge_imported_or_no_auth_are_refused() {
        fun refused(v: KeyAttestation.Verdict) = assertTrue(v.toString(), v is KeyAttestation.Verdict.Refused)
        refused(KeyAttestation.judge(KeyAttestation.parse(extension(0, challenge, goodHardware)), challenge))
        refused(KeyAttestation.judge(KeyAttestation.parse(extension(2, challenge, goodHardware)), ByteArray(32)))
        val imported = seq(explicit(2, int(0x02, 3)), explicit(702, int(0x02, 2)))
        refused(KeyAttestation.judge(KeyAttestation.parse(extension(2, challenge, imported)), challenge))
        val noAuth = seq(explicit(2, int(0x02, 3)), explicit(503, nul()), explicit(702, int(0x02, 0)))
        refused(KeyAttestation.judge(KeyAttestation.parse(extension(2, challenge, noAuth)), challenge))
        val rsa = seq(explicit(2, int(0x02, 1)), explicit(702, int(0x02, 0)))
        refused(KeyAttestation.judge(KeyAttestation.parse(extension(2, challenge, rsa)), challenge))
    }

    @Test fun a_pin_unlockable_key_a_time_window_or_an_open_boot_are_refused() {
        fun verdict(h: ByteArray) = KeyAttestation.judge(KeyAttestation.parse(extension(2, challenge, h)), challenge)
        fun refused(v: KeyAttestation.Verdict) = assertTrue(v.toString(), v is KeyAttestation.Verdict.Refused)
        refused(verdict(hw(auth = 3)))
        refused(verdict(hw(auth = 1)))
        refused(verdict(hw(explicit(505, int(0x02, 30)))))
        assertEquals(KeyAttestation.Verdict.Hardware(KeyAttestation.Level.STRONGBOX), verdict(hw(explicit(505, int(0x02, 0)))))
        refused(verdict(hw(root = rot(false, 0))))
        refused(verdict(hw(root = rot(true, 2))))
        refused(verdict(hw(root = rot(true, 3))))
        refused(verdict(hw(root = ByteArray(0))))
        // A locked, self-signed boot (an OS the owner installed and locked) is accepted.
        assertEquals(KeyAttestation.Verdict.Hardware(KeyAttestation.Level.STRONGBOX), verdict(hw(root = rot(true, 1))))
    }

    @Test fun an_empty_chain_is_refused() {
        assertTrue(KeyAttestation.check(emptyList(), challenge, ByteArray(0)) is KeyAttestation.Verdict.Refused)
    }
}
