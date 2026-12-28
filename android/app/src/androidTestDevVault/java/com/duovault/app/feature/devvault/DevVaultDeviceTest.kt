package com.duovault.app.feature.devvault

import android.graphics.Bitmap
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.test.platform.app.InstrumentationRegistry
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.KeyStore
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import uniffi.duovault_vault_dev.PlatformException
import uniffi.duovault_vault_dev.SecretItem

/** Keystore, hệ tệp và bộ giải mã ảnh thật của emulator. */
class DevVaultDeviceTest {
    private val alias = "com.duovault.dev-vault.test"
    private val folder =
        File(InstrumentationRegistry.getInstrumentation().targetContext.noBackupFilesDir, "dev-vault-keys-test")
    private val platform = DevVaultPlatform(folder, alias)

    @Before @After fun clean() {
        folder.deleteRecursively()
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(alias)
    }

    @Test fun secretsSurviveAndStayEncrypted() {
        assertNull(platform.load(SecretItem.DEVICE_KEY))
        val secret = "bí mật giả đủ dài để tìm".toByteArray()
        platform.save(SecretItem.DEVICE_KEY, "cũ".toByteArray())
        platform.save(SecretItem.DEVICE_KEY, secret)
        assertArrayEquals(secret, DevVaultPlatform(folder, alias).load(SecretItem.DEVICE_KEY))
        assertNull(platform.load(SecretItem.IDENTITY))
        val files = folder.listFiles()!!.toList()
        assertEquals(listOf("device-key"), files.map { it.name })
        assertFalse(files.single().readBytes().decodeToString().contains("bí mật giả"))
        assertNull("The wrapping key must not be exportable", platform.existingKey()!!.encoded)
    }

    /** Marker corruption is an invalid marker, not absence; other storage errors fail closed. */
    @Test fun damagedSwappedOrOrphanedItemsAreUnavailable() {
        platform.save(SecretItem.DEVICE_KEY, byteArrayOf(1))
        platform.save(SecretItem.ANCHOR, byteArrayOf(2))
        val anchor = File(folder, "anchor")
        val good = anchor.readBytes()
        for (bad in listOf(
            byteArrayOf(), good.copyOf(5), good.copyOf(good.size - 1),
            good.clone().also { it[0] = 2 }, good.clone().also { it[good.size - 1] = (it[good.size - 1] + 1).toByte() },
            File(folder, "device-key").readBytes(),
        )) {
            anchor.writeBytes(bad)
            assertArrayEquals(byteArrayOf(), platform.load(SecretItem.ANCHOR))
        }
        anchor.writeBytes(good)
        assertArrayEquals(byteArrayOf(2), platform.load(SecretItem.ANCHOR))
        // Never allow corruption of identity material to use the marker path.
        val device = File(folder, "device-key")
        device.writeBytes(good)
        assertThrows(PlatformException.Unavailable::class.java) { platform.load(SecretItem.DEVICE_KEY) }
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(alias)
        assertThrows(PlatformException.Unavailable::class.java) { platform.load(SecretItem.ANCHOR) }
    }

    @Test fun photosAreScaledInMemoryAndJunkIsRefused() {
        val sample = AndroidDevVaultImages.sample(3)
        val prepared = AndroidDevVaultImages.prepare(sample, "Ảnh")!!
        assertArrayEquals(sample, prepared.content)
        val small = AndroidDevVaultImages.decode(prepared.thumbnail, 3_000)!!
        assertEquals(300 to 400, small.width to small.height)
        val full = AndroidDevVaultImages.decode(sample, 3_000)!!
        assertEquals(1_200 to 1_600, full.width to full.height)
        assertNull(AndroidDevVaultImages.prepare("không phải ảnh".toByteArray(), "Ảnh"))
        assertNull(AndroidDevVaultImages.decode(byteArrayOf(), 400))
        // Ảnh rất dẹt không được co về cạnh 0.
        val flat = ByteArrayOutputStream()
        Bitmap.createBitmap(4_000, 2, Bitmap.Config.ARGB_8888).compress(Bitmap.CompressFormat.PNG, 100, flat)
        assertEquals(1, AndroidDevVaultImages.decode(flat.toByteArray(), 400)!!.asAndroidBitmap().height)
    }
}
