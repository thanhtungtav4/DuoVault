package com.duovault.app.feature.devvault

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import com.duovault.app.feature.devlogin.devOtpEmulatorAvailable
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.security.KeyStore
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import uniffi.duovault_vault_dev.DevVault
import uniffi.duovault_vault_dev.Platform
import uniffi.duovault_vault_dev.PlatformException
import uniffi.duovault_vault_dev.SecretItem

/**
 * Chỗ giữ khóa của két thử. Keystore không cất được dữ liệu tùy ý như Keychain, nên mỗi
 * mục là một tệp đã mã hóa bằng khóa AES nằm trong Keystore và không lấy ra được.
 *
 * Tệp: `1 | IV 12 byte | bản mã và thẻ GCM`; tên mục là dữ liệu kèm, nên không tráo được
 * tệp này với tệp kia. Thứ này không thấy được việc chép lại **cả** thư mục cũ.
 */
internal class DevVaultPlatform(
    private val folder: File,
    private val alias: String = "com.duovault.dev-vault",
) : Platform {
    @Synchronized
    override fun load(item: SecretItem): ByteArray? = orUnavailable {
        val file = file(item)
        // "Chưa từng có" chỉ khi hệ tệp nói rõ như vậy; mọi lỗi khác là "không đọc được".
        try {
            Os.stat(file.path)
        } catch (error: ErrnoException) {
            if (error.errno == OsConstants.ENOENT) return@orUnavailable null
            throw error
        }
        openDevVaultItem(item, file.readBytes(), ::existingKey)
    }

    @Synchronized
    override fun save(item: SecretItem, value: ByteArray) = orUnavailable {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, existingKey() ?: newKey())
        cipher.updateAAD(name(item).toByteArray())
        val sealed = cipher.doFinal(value)
        if (cipher.iv.size != IV_BYTES) throw IOException("Unexpected IV")
        if (!folder.isDirectory && !folder.mkdirs()) throw IOException("No folder")
        val temporary = File(folder, "${name(item)}.new")
        FileOutputStream(temporary).use {
            it.write(byteArrayOf(VERSION))
            it.write(cipher.iv)
            it.write(sealed)
            it.fd.sync()
        }
        Os.rename(temporary.path, file(item).path)
        // Chưa đồng bộ thư mục thì mất điện có thể làm tệp quay về bản cũ. Thư mục cha
        // cũng vậy: nó giữ tên của thư mục này, vừa tạo ở lần lưu đầu. Làm mỗi lần lưu
        // vì lần trước có thể đã hỏng giữa chừng.
        syncDirectory(folder)
        syncDirectory(folder.parentFile ?: throw IOException("No parent folder"))
    }

    private fun syncDirectory(path: File) {
        val directory = Os.open(path.path, OsConstants.O_RDONLY, 0)
        try {
            Os.fsync(directory)
        } finally {
            Os.close(directory)
        }
    }

    override fun freeBytes(): ULong? = folder.usableSpace.takeIf { it > 0 }?.toULong()

    internal fun existingKey(): SecretKey? =
        KeyStore.getInstance(PROVIDER).apply { load(null) }.getKey(alias, null) as SecretKey?

    private fun newKey(): SecretKey = try {
        generate(strongBox = true)
    } catch (_: StrongBoxUnavailableException) {
        generate(strongBox = false)
    }

    private fun generate(strongBox: Boolean): SecretKey {
        val purposes = KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        val spec = KeyGenParameterSpec.Builder(alias, purposes)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUnlockedDeviceRequired(true)
            .setIsStrongBoxBacked(strongBox)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER).apply { init(spec) }.generateKey()
    }

    private fun file(item: SecretItem) = File(folder, name(item))

    private fun name(item: SecretItem) = secretItemName(item)

    /** Mọi lỗi đều thành "không dùng được lúc này", không bao giờ thành "chưa từng có". */
    private inline fun <T> orUnavailable(work: () -> T): T = try {
        work()
    } catch (_: Exception) {
        throw PlatformException.Unavailable()
    }

    private companion object {
        const val PROVIDER = "AndroidKeyStore"
    }
}

/** Thư mục riêng của app, không vào bản sao lưu. Khóa nằm ngoài thư mục của két. */
internal fun devVaultOnThisDevice(context: () -> Context): DevVault {
    // The factory itself is the boundary, before touching context, disk,
    // native code or Keystore. UI availability is only presentation.
    if (!devOtpEmulatorAvailable()) throw SecurityException("Test vault unavailable")
    val app = context()
    val root = File(app.noBackupFilesDir, "dev-vault")
    if (!root.isDirectory && !root.mkdirs()) throw IOException("No vault folder")
    return DevVault(root.path, DevVaultPlatform(File(app.noBackupFilesDir, "dev-vault-keys")))
}

// Envelope handling is shared by the device adapter and JVM tests.
private const val TRANSFORMATION = "AES/GCM/NoPadding"
private const val VERSION: Byte = 1
private const val IV_BYTES = 12
private const val TAG_BITS = 128
private const val HEADER = 1 + IV_BYTES

private fun secretItemName(item: SecretItem) = when (item) {
    SecretItem.DEVICE_KEY -> "device-key"
    SecretItem.IDENTITY -> "identity"
    SecretItem.ANCHOR -> "anchor"
}

internal fun openDevVaultItem(item: SecretItem, stored: ByteArray, existingKey: () -> SecretKey?): ByteArray {
    // A missing/unavailable wrapping key is not a damaged marker. Check
    // it first; all I/O or provider errors other than proven corruption
    // continue to fail closed. Only the anchor has a read-only recovery path.
    val key = existingKey() ?: throw IOException("Keystore key missing")
    fun damaged(): ByteArray {
        if (item == SecretItem.ANCHOR) return byteArrayOf() // invalid anchor, never a new/valid anchor
        throw IOException("Invalid item")
    }
    if (stored.size < HEADER + TAG_BITS / 8 || stored[0] != VERSION) return damaged()
    val cipher = Cipher.getInstance(TRANSFORMATION)
    cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, stored, 1, IV_BYTES))
    cipher.updateAAD(secretItemName(item).toByteArray())
    return try {
        cipher.doFinal(stored, HEADER, stored.size - HEADER)
    } catch (_: AEADBadTagException) {
        damaged()
    }
}
