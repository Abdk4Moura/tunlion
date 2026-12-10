package com.tunlion.android

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The opt-in sealed copy of the recovery words (spec R-D). The words are
 * encrypted under an AES key that never leaves the Android Keystore
 * (StrongBox when the phone has one), and every use of that key needs a
 * strong biometric. The ciphertext lives in no-backup storage; the manifest
 * keeps it out of cloud backup and device transfer. Nothing here talks to a
 * network or any cloud store.
 */
internal object SealedPhrase {
    private const val ALIAS = "tunlion-recovery-seal"
    private fun file(context: Context) = File(context.noBackupFilesDir, "recovery.sealed")

    fun available(context: Context): Boolean =
        BiometricManager.from(context).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS

    fun has(context: Context) = file(context).exists()

    /** Removes the copy and its key. The paper stays the only copy. */
    fun remove(context: Context) {
        file(context).delete()
        runCatching { KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(ALIAS) }
    }

    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
            .apply {
                // Every use asks: no validity window.
                if (Build.VERSION.SDK_INT >= 30) setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                @Suppress("DEPRECATION")
                if (Build.VERSION.SDK_INT < 30) setUserAuthenticationValidityDurationSeconds(-1)
                if (strongBox && Build.VERSION.SDK_INT >= 28) setIsStrongBoxBacked(true)
            }.build()
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        return try {
            generator.init(spec(strongBox = true)); generator.generateKey()
        } catch (_: Exception) {
            // No StrongBox on this phone: the TEE-backed key, with the same rules.
            generator.init(spec(strongBox = false)); generator.generateKey()
        }
    }

    private fun prompt(activity: FragmentActivity, title: String, cipher: Cipher, done: (Cipher?) -> Unit) {
        val info = BiometricPrompt.PromptInfo.Builder().setTitle(title)
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG).build()
        BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) { done(result.cryptoObject?.cipher) }
            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) { done(null) }
        }).authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    /** Seal [phrase] after a fingerprint. Reports whether the copy was kept. */
    fun seal(activity: FragmentActivity, phrase: String, done: (Boolean) -> Unit) {
        val cipher = try { Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key()) } }
            catch (_: Exception) { done(false); return }
        prompt(activity, "Keep your recovery words on this phone", cipher) { unlocked ->
            val ok = unlocked != null && runCatching {
                val sealed = unlocked.doFinal(phrase.toByteArray(Charsets.UTF_8))
                val iv = unlocked.iv
                file(activity).writeBytes(byteArrayOf(iv.size.toByte()) + iv + sealed)
            }.isSuccess
            done(ok)
        }
    }

    /** Open the copy after a fingerprint; null when cancelled or unreadable. */
    fun open(activity: FragmentActivity, done: (String?) -> Unit) {
        val bytes = runCatching { file(activity).readBytes() }.getOrNull() ?: return done(null)
        // A short, empty or damaged file is unreadable, never a crash: GCM's IV is 12 bytes here,
        // and the tag alone is 16.
        if (bytes.isEmpty()) return done(null)
        val ivLen = bytes[0].toInt()
        if (ivLen !in 12..16 || bytes.size < 1 + ivLen + 16) return done(null)
        val cipher = try {
            Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, bytes, 1, ivLen))
            }
        } catch (_: Exception) { done(null); return }
        prompt(activity, "Show your recovery words", cipher) { unlocked ->
            done(unlocked?.let { c -> runCatching { String(c.doFinal(bytes, 1 + ivLen, bytes.size - 1 - ivLen), Charsets.UTF_8) }.getOrNull() })
        }
    }
}

/** Strings for the sealed copy (spec §22.1, R-D). */
internal object SealStrings {
    const val OFFER_TITLE = "Keep a sealed copy on this phone?"
    const val OFFER_BODY = "Your fingerprint unlocks it, and it never leaves this phone. It helps if you lose the paper. " +
        "It does not help if you lose this phone, and anyone who can unlock this phone with your fingerprint can read the words."
    const val KEEP = "Keep a sealed copy"
    const val NOT_NOW = "Not now"
    const val KEPT = "Sealed copy kept on this phone."
    const val CANCELLED = "Fingerprint was cancelled. Nothing was saved."
    const val REMOVE_TITLE = "Remove the sealed copy?"
    const val REMOVE_BODY = "The paper will be the only copy of your recovery words."
    const val REMOVE_CONFIRM = "Remove"
    const val ROW = "Sealed copy on this phone"
    const val ROW_OFF_DETAIL = "You can keep a copy only while setting up."
    const val SHOW = "Show the words"
    const val REMOVE = "Remove the sealed copy"
    const val REMOVED = "Removed. The paper is now the only copy."
}
