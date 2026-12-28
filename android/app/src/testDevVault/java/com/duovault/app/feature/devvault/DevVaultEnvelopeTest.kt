package com.duovault.app.feature.devvault

import java.io.IOException
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.*
import org.junit.Test
import uniffi.duovault_vault_dev.SecretItem

class DevVaultEnvelopeTest {
    private val key = SecretKeySpec(ByteArray(32) { it.toByte() }, "AES")
    private fun sealed(name: String): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(name.toByteArray())
        return byteArrayOf(1) + cipher.iv + cipher.doFinal(byteArrayOf(2))
    }

    @Test fun knownDamagedAnchorIsDistinctFromUnavailableIdentityOrKey() {
        val good = sealed("anchor")
        assertArrayEquals(byteArrayOf(2), openDevVaultItem(SecretItem.ANCHOR, good) { key })
        for (bad in listOf(byteArrayOf(), good.copyOf(5), good.copyOf(good.size - 1),
            good.clone().also { it[0] = 2 }, good.clone().also { it[it.lastIndex] = (it.last() + 1).toByte() },
            sealed("device-key"))) {
            assertArrayEquals(byteArrayOf(), openDevVaultItem(SecretItem.ANCHOR, bad) { key })
        }
        assertThrows(Exception::class.java) { openDevVaultItem(SecretItem.IDENTITY, byteArrayOf()) { key } }
        assertThrows(Exception::class.java) { openDevVaultItem(SecretItem.DEVICE_KEY, good) { key } }
        assertThrows(IOException::class.java) { openDevVaultItem(SecretItem.ANCHOR, good) { null } }
        assertThrows(IOException::class.java) { openDevVaultItem(SecretItem.ANCHOR, byteArrayOf()) { null } }
    }
}
