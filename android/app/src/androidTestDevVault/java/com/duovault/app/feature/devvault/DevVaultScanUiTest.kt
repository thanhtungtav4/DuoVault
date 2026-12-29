package com.duovault.app.feature.devvault

import android.content.res.Configuration
import androidx.activity.compose.setContent
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import com.duovault.app.MainActivity
import com.duovault.app.R
import com.duovault.app.ui.theme.DuoVaultTheme
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import uniffi.duovault_vault_dev.DevVaultInterface
import uniffi.duovault_vault_dev.NewPhoto
import uniffi.duovault_vault_dev.OpenedVault
import uniffi.duovault_vault_dev.Photo
import uniffi.duovault_vault_dev.ScanProgress

/** Chỉ thử cách hiển thị với số đếm giả, không cần mở két hay Keystore. */
class DevVaultScanUiTest {
    @get:Rule val compose = createAndroidComposeRule<MainActivity>()

    private class FakeVault : DevVaultInterface {
        val release = CountDownLatch(1)
        private var count = 0
        override fun session() = 0uL
        override fun exists() = true
        override fun lock() = Unit
        override fun isUnlocked() = true
        override fun unlock(session: ULong, password: String) = OpenedVault(false, 0uL)
        override fun photos(session: ULong) = List(4) { Photo("id$it", "sample", 0uL, 1uL) }
        override fun thumbnail(session: ULong, id: String) = byteArrayOf()
        override fun scanStep(session: ULong): ScanProgress {
            check(android.os.Looper.myLooper() != android.os.Looper.getMainLooper())
            check(release.await(15, TimeUnit.SECONDS))
            count += 1
            return ScanProgress(4uL, count.coerceAtMost(3).toULong(), 1uL, if (count > 1) 1uL else 0uL, if (count == 4) 1uL else 0uL)
        }
        override fun addPhoto(session: ULong, photo: NewPhoto): Nothing = error("unused")
        override fun create(session: ULong, password: String): Nothing = error("unused")
        override fun photo(session: ULong, id: String): Nothing = error("unused")
        override fun remove(session: ULong, id: String): Nothing = error("unused")
        override fun unlockWithRecovery(session: ULong, recoveryKey: String): Nothing = error("unused")
    }

    @Test fun checkingAndPartialResultStayDistinct() = runBlocking {
        val fake = FakeVault()
        val activity = compose.activity
        val model = DevVaultViewModel({ fake }, AndroidDevVaultImages, { "sample" }, { true })
        try {
            compose.runOnUiThread {
                activity.setContent { DuoVaultTheme { DevVaultScreen(model) } }
                model.open()!!
            }.join()
            compose.runOnUiThread { model.unlock("fake", false)!! }.join()
            val checking = activity.getString(R.string.devvault_checking, 0, 4)
            compose.onNodeWithText(checking).assertExists()
            compose.onNodeWithText(activity.getString(R.string.devvault_checked, 4, 4)).assertDoesNotExist()
            fake.release.countDown()
            compose.waitUntil(10_000) { model.state.value.scan?.checking == false }
            compose.onNodeWithText(checking).assertDoesNotExist()
            compose.onNodeWithText(activity.getString(R.string.devvault_checked, 3, 4)).assertExists()
            for (id in listOf(R.plurals.devvault_scan_damaged, R.plurals.devvault_scan_missing, R.plurals.devvault_scan_unavailable)) {
                compose.onNodeWithText(activity.resources.getQuantityString(id, 1, 1)).assertExists()
            }
        } finally {
            fake.release.countDown()
            compose.runOnUiThread { model.close() }
        }
    }

    @Test fun packagedScanCountsInBothLanguages() {
        val app = compose.activity
        fun labels(language: String): List<String> {
            val configuration = Configuration(app.resources.configuration).apply { setLocale(Locale.forLanguageTag(language)) }
            val resources = app.createConfigurationContext(configuration).resources
            return listOf(
                resources.getString(R.string.devvault_checking, 1, 3),
                resources.getQuantityString(R.plurals.devvault_scan_damaged, 1, 1),
                resources.getQuantityString(R.plurals.devvault_scan_missing, 2, 2),
                resources.getQuantityString(R.plurals.devvault_scan_unavailable, 2, 2),
            )
        }
        assertEquals(listOf(
            "Đang kiểm tra ảnh · Đã kiểm 1/3", "Có 1 ảnh hỏng", "2 ảnh bị mất tệp",
            "2 ảnh chưa kiểm được. Mở lại két để thử lại.",
        ), labels("vi"))
        assertEquals(listOf(
            "Checking photos · 1/3 checked", "1 damaged photo", "2 photos have missing files",
            "2 photos could not be checked. Reopen the vault to retry.",
        ), labels("en"))
    }
}
