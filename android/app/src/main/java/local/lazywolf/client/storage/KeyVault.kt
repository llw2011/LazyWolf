package local.lazywolf.client.storage

import android.content.Context
import android.content.pm.PackageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyStore
import java.security.ProviderException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Only AES wrapping keys live here; WireGuard bytes are never imported as strings. */
internal class KeyVault(private val context: Context, internal val alias: String) {
    private fun keyStore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    fun existing(): SecretKey {
        try {
            return (keyStore().getKey(alias, null) as? SecretKey)
                ?: throw StoreException(StoreException.Code.KEY_UNAVAILABLE)
        } catch (_: Exception) {
            throw StoreException(StoreException.Code.KEY_UNAVAILABLE)
        }
    }

    /** Only called for a store with no committed record, never while opening one. */
    fun prepare(): SecretKey {
        try {
            val ks = keyStore()
            if (ks.containsAlias(alias)) return existing()
            if (context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)) {
                try {
                    return generate(strongBox = true)
                } catch (_: StrongBoxUnavailableException) {
                    // The platform explicitly says StrongBox cannot supply this key.
                } catch (error: ProviderException) {
                    if (error.cause !is StrongBoxUnavailableException) throw error
                }
            }
            return generate(strongBox = false)
        } catch (_: Exception) {
            throw StoreException(StoreException.Code.KEY_UNAVAILABLE)
        }
    }

    private fun generate(strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(false)
            .setIsStrongBoxBacked(strongBox)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            .apply { init(spec) }.generateKey()
    }

    fun encrypt(key: SecretKey, plaintext: ByteArray, aad: ByteArray): Sealed {
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            // Let Android Keystore generate a fresh IV; never pass an encryption IV.
            cipher.init(Cipher.ENCRYPT_MODE, key)
            cipher.updateAAD(aad)
            val ciphertext = cipher.doFinal(plaintext)
            val iv = cipher.iv
            if (iv.size != 12) throw StoreException(StoreException.Code.KEY_UNAVAILABLE)
            return Sealed(iv, ciphertext)
        } catch (_: Exception) {
            throw StoreException(StoreException.Code.KEY_UNAVAILABLE)
        }
    }

    fun decrypt(key: SecretKey, sealed: Sealed, aad: ByteArray): ByteArray {
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, sealed.iv))
            cipher.updateAAD(aad)
            return cipher.doFinal(sealed.ciphertext)
        } catch (_: javax.crypto.AEADBadTagException) {
            throw StoreException(StoreException.Code.CORRUPT)
        } catch (_: Exception) {
            throw StoreException(StoreException.Code.KEY_UNAVAILABLE)
        }
    }

    fun delete() {
        try {
            val ks = keyStore()
            if (ks.containsAlias(alias)) ks.deleteEntry(alias)
        } catch (_: Exception) {
            throw StoreException(StoreException.Code.KEY_UNAVAILABLE)
        }
    }

    class Sealed(val iv: ByteArray, val ciphertext: ByteArray)
}
