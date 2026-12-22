package ru.netpanel.wg

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Хранит конфиг туннеля (в нём приватный ключ) в файле, зашифрованном ключом из Android Keystore.
 * Сам ключ шифрования из Keystore достать нельзя, поэтому файл бесполезен вне этого телефона и этого приложения.
 */
class ConfigStore(ctx: Context) {
    private val file = File(ctx.filesDir, "tunnel.enc")

    fun has(): Boolean = file.exists()

    fun save(text: String) {
        val c = Cipher.getInstance(TRANSFORM)
        c.init(Cipher.ENCRYPT_MODE, key())
        val iv = c.iv
        val ct = c.doFinal(text.toByteArray(Charsets.UTF_8))
        val tmp = File(file.parentFile, "tunnel.enc.tmp")
        tmp.writeBytes(byteArrayOf(iv.size.toByte()) + iv + ct)
        if (!tmp.renameTo(file)) { file.delete(); check(tmp.renameTo(file)) { "не удалось сохранить конфиг" } }
    }

    fun load(): String? {
        if (!file.exists()) return null
        return try {
            val raw = file.readBytes()
            val n = raw[0].toInt()
            val c = Cipher.getInstance(TRANSFORM)
            c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, raw, 1, n))
            String(c.doFinal(raw, 1 + n, raw.size - 1 - n), Charsets.UTF_8)
        } catch (e: Exception) {
            null // ключ Keystore пропал (сброс блокировки экрана и т.п.): конфиг придётся импортировать заново
        }
    }

    fun clear() {
        file.delete()
    }

    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        g.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return g.generateKey()
    }

    private companion object {
        const val ALIAS = "netpanel_tunnel_key"
        const val TRANSFORM = "AES/GCM/NoPadding"
    }
}
