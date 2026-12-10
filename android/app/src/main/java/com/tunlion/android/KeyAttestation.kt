package com.tunlion.android

import java.security.MessageDigest
import java.security.cert.X509Certificate

/**
 * The one check of the chip key's hardware attestation, at enrolment, before
 * the key is offered to the core as an owner key at chip rank. Not a runtime
 * trust input: after enrolment only signatures count, as for every owner key.
 *
 * What it proves: the chain verifies up to one of Google's hardware
 * attestation roots (pinned by public key), the leaf certifies exactly this
 * public key, the attestation and the key live in a TEE or StrongBox, the key
 * was generated inside it (not imported), it needs user authentication, and
 * the attestation carries the challenge this enrolment chose, the key needs a
 * strong biometric (fingerprint) for each use with no time window, and the
 * phone booted verified software with a locked bootloader.
 *
 * Boot state: a refused key is one whose RootOfTrust says the bootloader is
 * unlocked, or the boot is Unverified or Failed. With an unlocked bootloader
 * the attestation itself is still the TEE's, but the software that drives the
 * prompt and decides what is signed can be anything, so the key would not be
 * the chip-rank promise (the person sees what they sign). SelfSigned with a
 * locked bootloader (an OS the owner installed and locked, such as
 * GrapheneOS) is accepted: the chain of trust is intact, only its root is not
 * Google's.
 *
 * Validity dates are not checked, as Google's attestation verifier does not:
 * a StrongBox batch certificate may have passed its notAfter while the chain
 * still proves the key is in hardware (seen on a Pixel 6a). The pinned root
 * and the challenge bound to this enrolment are what make it current.
 */
object KeyAttestation {
    /** The Android key attestation extension (KeyDescription). */
    const val OID = "1.3.6.1.4.1.11129.2.1.17"

    /**
     * SHA-256 of the SubjectPublicKeyInfo of Google's hardware attestation
     * roots (https://android.googleapis.com/attestation/root): the RSA root
     * every certificate since 2016 reuses, and the 2025 ECDSA P-384 root.
     */
    val ROOT_KEYS = setOf(
        "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae",
        "3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec",
    )

    enum class Level { SOFTWARE, TEE, STRONGBOX }

    sealed interface Verdict {
        data class Hardware(val level: Level) : Verdict
        data class Refused(val reason: String) : Verdict
    }

    /** The attested facts read from the leaf's KeyDescription. */
    data class Description(
        val attestationLevel: Level,
        val keyLevel: Level,
        val challenge: ByteArray,
        /** Tags present in the hardware-enforced list, with their integer value when they have one. */
        val hardware: Map<Int, Long?>,
        /** The hardware list's RootOfTrust (tag 704), when present. */
        val rootOfTrust: RootOfTrust? = null,
    )

    /** deviceLocked and verifiedBootState (0 Verified, 1 SelfSigned, 2 Unverified, 3 Failed). */
    data class RootOfTrust(val deviceLocked: Boolean, val bootState: Long)

    // Authorization list tags (KeyMint).
    private const val TAG_ALGORITHM = 2
    private const val TAG_NO_AUTH_REQUIRED = 503
    private const val TAG_USER_AUTH_TYPE = 504
    private const val TAG_AUTH_TIMEOUT = 505
    private const val TAG_ORIGIN = 702
    private const val TAG_ROOT_OF_TRUST = 704
    private const val AUTH_FINGERPRINT = 2L
    private const val ALGORITHM_EC = 3L
    private const val ORIGIN_GENERATED = 0L

    fun check(
        chain: List<X509Certificate>,
        challenge: ByteArray,
        publicKey: ByteArray,
        roots: Set<String> = ROOT_KEYS,
    ): Verdict {
        if (chain.isEmpty()) return Verdict.Refused("no attestation certificates")
        try {
            for (i in 0 until chain.size - 1) chain[i].verify(chain[i + 1].publicKey)
            val root = chain.last()
            root.verify(root.publicKey)
            if (sha256Hex(root.publicKey.encoded) !in roots) return Verdict.Refused("the attestation is not from Google's hardware root")
        } catch (e: Exception) {
            return Verdict.Refused("the attestation chain does not verify (${e.javaClass.simpleName})")
        }
        val leaf = chain.first()
        if (!leaf.publicKey.encoded.contentEquals(publicKey)) return Verdict.Refused("the attestation is for another key")
        val raw = leaf.getExtensionValue(OID) ?: return Verdict.Refused("the key has no attestation")
        val d = try { parse(raw) } catch (e: Exception) {
            return Verdict.Refused("the attestation does not parse")
        }
        return judge(d, challenge)
    }

    /** The decision on parsed facts. Pure, so it is tested without a device. */
    fun judge(d: Description, challenge: ByteArray): Verdict {
        if (!d.challenge.contentEquals(challenge)) return Verdict.Refused("the attestation is for another enrolment")
        if (d.attestationLevel == Level.SOFTWARE || d.keyLevel == Level.SOFTWARE)
            return Verdict.Refused("the key is not held in secure hardware")
        if (d.hardware[TAG_ORIGIN] != ORIGIN_GENERATED) return Verdict.Refused("the key was not generated in secure hardware")
        if (d.hardware[TAG_ALGORITHM] != ALGORITHM_EC) return Verdict.Refused("the key is not an EC key")
        if (d.hardware.containsKey(TAG_NO_AUTH_REQUIRED)) return Verdict.Refused("the key does not need your fingerprint")
        // Strong biometric only (BIOMETRIC_STRONG is the fingerprint class);
        // a key a PIN could unlock is not this key.
        if (d.hardware[TAG_USER_AUTH_TYPE] != AUTH_FINGERPRINT) return Verdict.Refused("the key is not unlocked by your fingerprint alone")
        // Per use: no timeout tag, or a zero one. A window would let one
        // touch sign several things.
        if (d.hardware.containsKey(TAG_AUTH_TIMEOUT) && d.hardware[TAG_AUTH_TIMEOUT] != 0L)
            return Verdict.Refused("the key stays unlocked after a touch")
        val root = d.rootOfTrust ?: return Verdict.Refused("the attestation does not say how the phone booted")
        if (!root.deviceLocked) return Verdict.Refused("this phone's bootloader is unlocked")
        if (root.bootState >= 2L) return Verdict.Refused("this phone did not boot verified software")
        return Verdict.Hardware(minOf(d.attestationLevel, d.keyLevel))
    }

    /** `raw` is getExtensionValue's bytes: an OCTET STRING holding the KeyDescription. */
    fun parse(raw: ByteArray): Description {
        val outer = Der(raw).next()
        require(outer.tag == 0x04) { "extension is not an OCTET STRING" }
        val seq = Der(outer.value).next()
        require(seq.tag == 0x30) { "KeyDescription is not a SEQUENCE" }
        val fields = Der(seq.value).all()
        require(fields.size >= 8) { "KeyDescription is short" }
        return Description(
            attestationLevel = level(fields[1]),
            keyLevel = level(fields[3]),
            challenge = fields[4].value,
            hardware = authorizations(fields[7]),
            rootOfTrust = rootOfTrust(fields[7]),
        )
    }

    private fun level(e: Der.Element): Level {
        require(e.tag == 0x0a) { "security level is not ENUMERATED" }
        return when (e.integer()) {
            0L -> Level.SOFTWARE
            1L -> Level.TEE
            2L -> Level.STRONGBOX
            else -> Level.SOFTWARE
        }
    }

    private fun authorizations(list: Der.Element): Map<Int, Long?> {
        require(list.tag == 0x30) { "AuthorizationList is not a SEQUENCE" }
        val out = HashMap<Int, Long?>()
        for (tagged in Der(list.value).all()) {
            // [n] EXPLICIT: context-specific, constructed, holding one value.
            val inner = Der(tagged.value).all().firstOrNull()
            out[tagged.number] = inner?.takeIf { it.tag == 0x02 || it.tag == 0x0a }?.integer()
        }
        return out
    }

    private fun rootOfTrust(list: Der.Element): RootOfTrust? {
        val tagged = Der(list.value).all().firstOrNull { it.number == TAG_ROOT_OF_TRUST } ?: return null
        val seq = Der(tagged.value).all().firstOrNull()?.takeIf { it.tag == 0x30 } ?: return null
        val f = Der(seq.value).all()
        if (f.size < 3 || f[1].tag != 0x01 || f[2].tag != 0x0a) return null
        return RootOfTrust(deviceLocked = f[1].value.firstOrNull()?.toInt() != 0, bootState = f[2].integer())
    }

    private fun sha256Hex(bytes: ByteArray) =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
}

/** A minimal DER reader: tag (with high tag numbers), length, value. */
class Der(private val bytes: ByteArray) {
    private var at = 0

    class Element(val tag: Int, val number: Int, val value: ByteArray) {
        fun integer(): Long {
            require(value.isNotEmpty() && value.size <= 8) { "integer size" }
            var v = if (value[0] < 0) -1L else 0L
            for (b in value) v = (v shl 8) or (b.toLong() and 0xff)
            return v
        }
    }

    fun next(): Element {
        val first = byte()
        var number = first and 0x1f
        if (number == 0x1f) {
            number = 0
            do {
                val b = byte()
                number = (number shl 7) or (b and 0x7f)
                require(number < (1 shl 24)) { "tag number" }
            } while (b and 0x80 != 0)
        }
        var length = byte()
        if (length and 0x80 != 0) {
            val n = length and 0x7f
            require(n in 1..4) { "length size" }
            length = 0
            repeat(n) { length = (length shl 8) or byte() }
        }
        require(length >= 0 && at + length <= bytes.size) { "length" }
        val value = bytes.copyOfRange(at, at + length)
        at += length
        return Element(first, number, value)
    }

    fun all(): List<Element> {
        val out = ArrayList<Element>()
        while (at < bytes.size) out += next()
        return out
    }

    private fun byte(): Int {
        require(at < bytes.size) { "truncated" }
        return bytes[at++].toInt() and 0xff
    }
}
