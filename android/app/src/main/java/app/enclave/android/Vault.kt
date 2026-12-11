package app.enclave.android

import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Fingerprint unlock for the app (replaces the passkey/PRF version the browser uses).
 *
 * Per alias (and server), an AES-256 key lives in the Android Keystore (hardware
 * backed where available) and can't be exported. Each use needs a successful
 * fingerprint/face check or the device PIN, enforced by the Keystore itself.
 * The page (PinUnlock in e2e-encryption.js) uses one alias per server: it seals
 * its random device secret and keeps only the sealed result in the WebView's
 * localStorage. It must not use one alias per account (that would show which
 * accounts are set up). Adding a new fingerprint to the device invalidates the key.
 */
class Vault(private val activity: MainActivity, private val origin: String) {
    private val authenticators = BIOMETRIC_STRONG or DEVICE_CREDENTIAL
    private val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    /** null if usable, otherwise a reason to show. */
    fun unavailableReason(): String? =
        when (activity.getSystemService(BiometricManager::class.java).canAuthenticate(authenticators)) {
            BiometricManager.BIOMETRIC_SUCCESS -> null
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED ->
                "Set up a screen lock (and a fingerprint) in the Android settings first."
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE, BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE ->
                "This device has no usable fingerprint sensor or screen lock."
            else -> "Fingerprint unlock is not available on this device."
        }

    fun seal(name: String, dataB64: String, reply: Reply) {
        val alias = alias(name)
        if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
        val cipher = Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, createKey(alias)) }
        authenticate(cipher, "Enable fingerprint unlock", reply) { c ->
            c.updateAAD(alias.toByteArray())
            val sealed = c.doFinal(Base64.decode(dataB64, Base64.DEFAULT))
            reply.ok(mapOf("iv" to b64(c.iv), "data" to b64(sealed)))
        }
    }

    fun open(name: String, ivB64: String, dataB64: String, reply: Reply) {
        val alias = alias(name)
        val key = keyStore.getKey(alias, null) as? SecretKey
        if (key == null) {
            reply.error("Fingerprint unlock is no longer set up on this device.", INVALIDATED)
            return
        }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        try {
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, Base64.decode(ivB64, Base64.DEFAULT)))
        } catch (_: KeyPermanentlyInvalidatedException) {
            keyStore.deleteEntry(alias)
            reply.error("The device's fingerprints or screen lock changed.", INVALIDATED)
            return
        }
        authenticate(cipher, "Unlock Enclave", reply) { c ->
            c.updateAAD(alias.toByteArray())
            reply.ok(mapOf("data" to b64(c.doFinal(Base64.decode(dataB64, Base64.DEFAULT)))))
        }
    }

    fun delete(name: String) {
        val alias = alias(name)
        if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
    }

    private fun authenticate(cipher: Cipher, title: String, reply: Reply, onSuccess: (Cipher) -> Unit) {
        activity.runWhenForeground { showPrompt(cipher, title, reply, onSuccess) }
    }

    private fun showPrompt(cipher: Cipher, title: String, reply: Reply, onSuccess: (Cipher) -> Unit) {
        val prompt = BiometricPrompt.Builder(activity)
            .setTitle(title)
            .setAllowedAuthenticators(authenticators)
            .build()
        prompt.authenticate(BiometricPrompt.CryptoObject(cipher), CancellationSignal(), activity.mainExecutor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    try {
                        onSuccess(result.cryptoObject?.cipher ?: cipher)
                    } catch (e: Exception) {
                        reply.error(e.message ?: e.javaClass.simpleName)
                    }
                }

                override fun onAuthenticationError(code: Int, message: CharSequence) {
                    val cancelled = code == BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED ||
                        code == BiometricPrompt.BIOMETRIC_ERROR_CANCELED
                    // Same error name as a cancelled WebAuthn prompt, so the page reacts the same way.
                    reply.error(message.toString(), if (cancelled) "NotAllowedError" else "Error")
                }
                // onAuthenticationFailed (finger not recognised): the prompt stays open.
            })
    }

    private fun createKey(alias: String): SecretKey =
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
                .setInvalidatedByBiometricEnrollment(true)
                .build())
        }.generateKey()

    /** One key per server and alias. */
    private fun alias(name: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest("$origin|$name".toByteArray())
        return "enclave-unlock-" + digest.joinToString("") { "%02x".format(it) }
    }

    private fun b64(bytes: ByteArray) = Base64.encodeToString(bytes, Base64.NO_WRAP)

    companion object {
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        /** Error name the page maps to "set it up again". */
        const val INVALIDATED = "InvalidStateError"
    }
}
