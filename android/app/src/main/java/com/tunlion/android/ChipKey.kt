package com.tunlion.android

import android.app.Activity
import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.annotation.RequiresApi
import java.lang.ref.WeakReference
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import uniffi.tunlion_core.OwnerPrompt
import uniffi.tunlion_core.OwnerSignException
import uniffi.tunlion_core.OwnerSigner

/**
 * This phone's security chip key: an EC P-256 Android Keystore key, in
 * StrongBox when the phone has one, else the TEE. It signs only after a strong
 * biometric for that one signature (no time window), it is invalidated by a
 * new fingerprint enrolment, it cannot be exported, and Keystore keys are
 * never part of a backup (the app also sets allowBackup="false").
 */
object ChipKey {
    const val ALIAS = "tunlion-owner-chip"

    /** Per-use strong-biometric keys and BiometricPrompt's authenticator classes need Android 11. */
    val supported: Boolean get() = Build.VERSION.SDK_INT >= 30

    enum class Biometric { READY, NONE_ENROLLED, NO_HARDWARE, UNAVAILABLE }

    fun biometric(context: Context): Biometric {
        if (!supported) return Biometric.NO_HARDWARE
        val manager = context.getSystemService(BiometricManager::class.java) ?: return Biometric.NO_HARDWARE
        return when (manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)) {
            BiometricManager.BIOMETRIC_SUCCESS -> Biometric.READY
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> Biometric.NONE_ENROLLED
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> Biometric.NO_HARDWARE
            else -> Biometric.UNAVAILABLE
        }
    }

    /** A key just made, with what attests it. */
    class Made(val compressed: ByteArray, val chain: List<X509Certificate>, val verdict: KeyAttestation.Verdict)

    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    fun exists(): Boolean = try { keyStore().containsAlias(ALIAS) } catch (_: Exception) { false }

    fun delete() { try { keyStore().deleteEntry(ALIAS) } catch (_: Exception) { } }

    /** The key's SEC1 compressed public key, when there is one. */
    fun publicKey(): ByteArray? = try {
        (keyStore().getCertificate(ALIAS)?.publicKey as? ECPublicKey)?.let(::compress)
    } catch (_: Exception) { null }

    /**
     * Make a new key (replacing one this app made earlier and never enrolled)
     * and check its attestation against a fresh challenge. Making the key
     * needs no biometric; every use does.
     */
    @RequiresApi(30)
    fun make(): Made {
        val challenge = ByteArray(32).also { SecureRandom().nextBytes(it) }
        delete()
        // The key the Keystore returned from generation: the attested leaf
        // must certify exactly this key, and it is the key the core records.
        val made = try {
            generate(challenge, strongBox = Build.VERSION.SDK_INT >= 28)
        } catch (_: StrongBoxUnavailableException) {
            generate(challenge, strongBox = false)
        }
        val public = made.public as ECPublicKey
        val chain = keyStore().getCertificateChain(ALIAS).map { it as X509Certificate }
        val verdict = KeyAttestation.check(chain, challenge, public.encoded)
        return Made(compress(public), chain, verdict)
    }

    @RequiresApi(30)
    private fun generate(challenge: ByteArray, strongBox: Boolean): java.security.KeyPair {
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            // 0: every signature needs its own strong biometric (a CryptoObject).
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(true)
            .setAttestationChallenge(challenge)
            .setIsStrongBoxBacked(strongBox)
            .build()
        return KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").run {
            initialize(spec)
            generateKeyPair()
        }
    }

    /** SEC1 compressed form: 0x02 or 0x03 by y's parity, then x. */
    fun compress(key: ECPublicKey): ByteArray {
        val x = fixed(key.w.affineX.toByteArray())
        val odd = key.w.affineY.testBit(0)
        return byteArrayOf(if (odd) 3 else 2) + x
    }

    private fun fixed(b: ByteArray): ByteArray = when {
        b.size == 32 -> b
        b.size > 32 -> b.copyOfRange(b.size - 32, b.size)
        else -> ByteArray(32 - b.size) + b
    }

    fun privateKey(): PrivateKey? = try { keyStore().getKey(ALIAS, null) as? PrivateKey } catch (_: Exception) { null }
}

/** The activity in front, for the system's biometric prompt. Set by MainActivity. */
object FrontActivity {
    @Volatile private var ref: WeakReference<Activity>? = null
    fun set(activity: Activity?) { ref = activity?.let(::WeakReference) }
    fun get(): Activity? = ref?.get()?.takeIf { !it.isFinishing && !it.isDestroyed }
}

/**
 * The core's signer callback: shows the system prompt with the core's sentence
 * and signs with the chip key once the person's strong biometric unlocks it.
 * Called on the core's calling thread (never the main thread); it blocks that
 * thread until the person answers, at most five minutes.
 */
class ChipSigner : OwnerSigner {
    override fun sign(message: ByteArray, prompt: OwnerPrompt): ByteArray {
        if (Build.VERSION.SDK_INT < 30) throw OwnerSignException.Failed("this Android version can't use the security chip for owner keys")
        return signApi30(message, prompt)
    }

    @RequiresApi(30)
    private fun signApi30(message: ByteArray, prompt: OwnerPrompt): ByteArray {
        val activity = FrontActivity.get() ?: throw OwnerSignException.Failed("tunlion is not in front")
        val key = ChipKey.privateKey() ?: throw OwnerSignException.Failed("this phone's chip key is missing")
        val signature = Signature.getInstance("SHA256withECDSA")
        try {
            signature.initSign(key)
        } catch (_: KeyPermanentlyInvalidatedException) {
            // The only failure that ends an ask as key_unusable (spec 12.1); every other one may pass.
            throw OwnerSignException.KeyInvalidated()
        }
        val answer = CompletableFuture<Result<ByteArray>>()
        val cancel = CancellationSignal()
        val executor = activity.mainExecutor
        executor.execute {
            val builder = BiometricPrompt.Builder(activity)
                .setTitle(prompt.title)
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setNegativeButton("Cancel", executor) { _, _ -> answer.complete(Result.failure(OwnerSignException.Cancelled())) }
            if (prompt.subtitle.isNotEmpty()) builder.setSubtitle(prompt.subtitle)
            if (prompt.detail.isNotEmpty()) builder.setDescription(prompt.detail)
            builder.build().authenticate(BiometricPrompt.CryptoObject(signature), cancel, executor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        answer.complete(runCatching {
                            val s = result.cryptoObject?.signature ?: error("no signature object")
                            s.update(message)
                            s.sign()
                        }.recoverCatching {
                            if (invalidated(it)) throw OwnerSignException.KeyInvalidated()
                            throw OwnerSignException.Failed("the chip did not sign (${it.javaClass.simpleName})")
                        })
                    }
                    override fun onAuthenticationError(code: Int, text: CharSequence) {
                        val cancelled = code == BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED ||
                            code == BiometricPrompt.BIOMETRIC_ERROR_CANCELED ||
                            code == BiometricPrompt.BIOMETRIC_ERROR_TIMEOUT
                        answer.complete(Result.failure(if (cancelled) OwnerSignException.Cancelled() else OwnerSignException.Failed(text.toString())))
                    }
                })
        }
        val result = try { answer.get(5, TimeUnit.MINUTES) } catch (_: java.util.concurrent.TimeoutException) {
            cancel.cancel()
            throw OwnerSignException.Cancelled()
        }
        return result.getOrElse {
            throw (it as? OwnerSignException ?: if (invalidated(it)) OwnerSignException.KeyInvalidated() else OwnerSignException.Failed(it.toString()))
        }
    }

    /** Whether the platform invalidated the key for good, anywhere in the cause chain. */
    private fun invalidated(t: Throwable): Boolean =
        generateSequence(t) { it.cause }.take(8).any { it is KeyPermanentlyInvalidatedException }
}
