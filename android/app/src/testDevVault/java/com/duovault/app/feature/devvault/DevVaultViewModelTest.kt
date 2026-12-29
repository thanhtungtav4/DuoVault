package com.duovault.app.feature.devvault

import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.ImageBitmapConfig
import androidx.compose.ui.graphics.colorspace.ColorSpace
import androidx.compose.ui.graphics.colorspace.ColorSpaces
import com.duovault.app.R
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import uniffi.duovault_vault_dev.DevVault
import uniffi.duovault_vault_dev.DevVaultInterface
import uniffi.duovault_vault_dev.NewPhoto
import uniffi.duovault_vault_dev.OpenedVault
import uniffi.duovault_vault_dev.Platform
import uniffi.duovault_vault_dev.PlatformException
import uniffi.duovault_vault_dev.ScanProgress
import uniffi.duovault_vault_dev.SecretItem

/** Chạy lõi Rust thật qua JNA trên hệ tệp thật của máy tính. Chỉ Keystore và ảnh là giả. */
class DevVaultViewModelTest {
    @get:Rule val temporary = TemporaryFolder()
    private val password = "mật khẩu giả"
    private val platform = MemoryPlatform()
    private val root by lazy { File(temporary.root, "vault").apply { mkdirs() } }

    private class MemoryPlatform : Platform {
        private val items = ConcurrentHashMap<SecretItem, ByteArray>()
        // Ghi mốc pending trước khi đổi danh mục, rồi mới ghi mốc đã chốt.
        @Volatile var allowedAnchorWrites: Int? = null
        @Volatile var damagedAnchor = false
        override fun load(item: SecretItem): ByteArray? {
            if (item != SecretItem.ANCHOR || !damagedAnchor) return items[item]
            return try {
                openDevVaultItem(item, byteArrayOf(1, 2), { javax.crypto.spec.SecretKeySpec(ByteArray(32), "AES") })
            } catch (_: Exception) {
                throw PlatformException.Unavailable()
            }
        }
        @Synchronized override fun save(item: SecretItem, value: ByteArray) {
            if (item == SecretItem.ANCHOR) allowedAnchorWrites?.let {
                if (it == 0) throw PlatformException.Unavailable()
                allowedAnchorWrites = it - 1
            }
            items[item] = value
        }
        override fun freeBytes(): ULong? = null
    }

    private data class FakeImage(val content: String) : ImageBitmap {
        override val width = 1
        override val height = 1
        override val colorSpace: ColorSpace get() = ColorSpaces.Srgb
        override val hasAlpha = false
        override val config get() = ImageBitmapConfig.Argb8888
        override fun readPixels(buffer: IntArray, startX: Int, startY: Int, width: Int, height: Int, bufferOffset: Int, stride: Int) = Unit
        override fun prepareToDraw() = Unit
    }

    private object FakeImages : DevVaultImages {
        override fun prepare(content: ByteArray, name: String) =
            if (content.isEmpty()) null else NewPhoto(name, content, "nhỏ ".toByteArray() + content)
        override fun decode(content: ByteArray, maxPixels: Int) = FakeImage(content.decodeToString())
        override fun sample(number: Int) = "ảnh giả $number".toByteArray()
    }

    /** Két thật, nhưng giữ một lần mở lại trước hoặc sau khi vào lõi để đóng app đúng lúc đó. */
    private class SlowVault(private val vault: DevVault, private val beforeCore: Boolean) : DevVaultInterface by vault {
        val started = CountDownLatch(1)
        val mayFinish = CountDownLatch(1)
        private fun hold() {
            started.countDown()
            check(mayFinish.await(30, TimeUnit.SECONDS))
        }
        override fun unlock(session: ULong, password: String): OpenedVault {
            if (beforeCore) hold()
            val opened = vault.unlock(session, password)
            if (!beforeCore) hold()
            return opened
        }
    }

    private fun vault() = DevVault(root.path, platform)

    private fun CoroutineScope.model(vault: DevVaultInterface = vault()) =
        DevVaultViewModel({ vault }, FakeImages, { "Ảnh $it" }, { true }, this)

    private suspend fun CoroutineScope.modelWithVault(): Pair<DevVaultViewModel, String> {
        val model = model()
        model.open()!!.join()
        assertEquals(DevVaultPage.Create, model.state.value.page)
        model.create(password, password)!!.join()
        val recovery = (model.state.value.page as DevVaultPage.RecoveryKey).key
        model.recoveryKeySaved()!!.join()
        assertEquals(DevVaultPage.Photos, model.state.value.page)
        return model to recovery
    }

    private suspend fun DevVaultViewModel.reopen(secret: String = password, isRecoveryKey: Boolean = false) {
        open()!!.join()
        assertEquals(DevVaultPage.Unlock, state.value.page)
        unlock(secret, isRecoveryKey)!!.join()
    }

    private suspend fun DevVaultViewModel.finishedScan() = withTimeout(15_000) {
        state.first { it.scan?.checking == false }.scan!!
    }

    @Test fun scanSeparatesBitFlipMissingAndTemporaryFailureOnReopen() = runBlocking {
        val (model, _) = modelWithVault()
        assertNull(model.state.value.scan)
        model.add(DevVaultImport(4) { FakeImages.sample(it) })!!.join()
        assertEquals(ScanProgress(4uL, 4uL, 0uL, 0uL, 0uL), model.finishedScan())
        val files = model.state.value.photos.map { File(root, "objects/${it.id}") }
        model.close()
        val bytes = files[0].readBytes()
        bytes[bytes.lastIndex] = (bytes.last().toInt() xor 1).toByte()
        files[0].writeBytes(bytes)
        assertTrue(files[1].delete())
        assertTrue(files[2].renameTo(File(root, "saved-object")))
        assertTrue(files[2].mkdir())
        model.reopen()
        assertEquals(ScanProgress(4uL, 3uL, 1uL, 1uL, 1uL), model.finishedScan())
        assertArrayEquals(bytes, files[0].readBytes())
        assertEquals(4, model.state.value.photos.size)
        model.remove(model.state.value.photos.single { it.id == files[0].name })!!.join()
        assertEquals(ScanProgress(3uL, 2uL, 0uL, 1uL, 1uL), model.finishedScan())
        model.close()
    }

    @Test fun scanDoesNotBlockViewingOrEditingAndLateResultCannotCrossSessions() = runBlocking {
        val (first, _) = modelWithVault()
        first.addSample()!!.join()
        first.close()
        val raw = vault()
        val main = Thread.currentThread()
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val slow = object : DevVaultInterface by raw {
            override fun scanStep(session: ULong): ScanProgress {
                check(Thread.currentThread() !== main)
                val result = raw.scanStep(session)
                if (started.count == 0L) return result
                started.countDown()
                check(release.await(15, TimeUnit.SECONDS))
                return result.copy(damaged = 1uL)
            }
        }
        val model = model(slow)
        try {
            model.reopen()
            withContext(Dispatchers.IO) { assertTrue(started.await(5, TimeUnit.SECONDS)) }
            assertEquals(ScanProgress(1uL, 0uL, 0uL, 0uL, 0uL), model.state.value.scan)
            assertTrue(model.state.value.scan!!.checking)
            assertFalse(model.state.value.busy)
            val photo = model.state.value.photos.single()
            model.view(photo)!!.join()
            assertNotNull(model.state.value.viewed?.image)
            model.addSample()!!.join()
            model.remove(photo)!!.join()
            assertNotEquals(photo.id, model.state.value.photos.single().id)
            model.close()
            assertEquals(DevVaultUiState(), model.state.value)
            assertFalse(raw.isUnlocked())
            model.reopen()
            assertEquals(ScanProgress(1uL, 1uL, 0uL, 0uL, 0uL), model.finishedScan())
        } finally {
            release.countDown()
        }
        // Đợi cả worker cũ, không kiểm ngay sau khi vừa nhả chốt.
        coroutineContext[kotlinx.coroutines.Job]!!.children.toList().forEach { it.join() }
        assertEquals(ScanProgress(1uL, 1uL, 0uL, 0uL, 0uL), model.state.value.scan)
        model.close()
    }

    @Test fun photoSurvivesLockingAndANewModel() = runBlocking {
        val (first, _) = modelWithVault()
        first.addSample()!!.join()
        assertNull(first.state.value.notice)
        assertEquals(1, first.state.value.photos.size)
        first.close()

        val model = model()
        model.reopen("sai")
        assertEquals(DevVaultPage.Unlock, model.state.value.page)
        assertEquals(R.string.devvault_error_wrong_password, model.state.value.notice)
        model.unlock(password, false)!!.join()
        val photo = model.state.value.photos.single()
        assertEquals("Ảnh 1", photo.name)
        assertEquals(FakeImage("nhỏ ảnh giả 0"), model.state.value.thumbnails[photo.id])
        model.view(photo)!!.join()
        assertEquals(FakeImage("ảnh giả 0"), model.state.value.viewed?.image)
        val files = root.walk().filter { it.isFile }.toList()
        assertTrue(files.size >= 6)
        files.forEach { assertFalse("Bản rõ trên đĩa", it.readBytes().decodeToString().contains("ảnh giả")) }
    }

    @Test fun closingForgetsEverythingOnScreen() = runBlocking {
        val (model, recovery) = modelWithVault()
        model.addSample()!!.join()
        model.view(model.state.value.photos.single())!!.join()
        model.close()
        assertEquals(DevVaultUiState(), model.state.value)
        model.reopen(recovery.lowercase(), isRecoveryKey = true)
        assertEquals(DevVaultPage.Photos, model.state.value.page)
    }

    @Test fun shortOrMismatchedPasswordCreatesNothing() = runBlocking {
        val model = model()
        model.open()!!.join()
        assertNull(model.create("1234567", "1234567"))
        assertEquals(R.string.devvault_error_short, model.state.value.notice)
        assertNull(model.create(password, password + "x"))
        assertEquals(R.string.devvault_error_mismatch, model.state.value.notice)
        model.close()
        model.open()!!.join()
        assertEquals(DevVaultPage.Create, model.state.value.page)
    }

    @Test fun removingAndUnreadablePhotos() = runBlocking {
        val (model, _) = modelWithVault()
        model.add(DevVaultImport(1) { byteArrayOf() })!!.join()
        assertEquals(R.string.devvault_error_unreadable, model.state.value.notice)
        model.add(DevVaultImport(1) { null })!!.join()
        assertEquals(R.string.devvault_error_unreadable, model.state.value.notice)
        assertTrue(model.state.value.photos.isEmpty())
        model.addSample()!!.join()
        model.addSample()!!.join()
        val gone = model.state.value.photos.first()
        model.view(gone)!!.join()
        model.remove(gone)!!.join()
        assertNull(model.state.value.viewed)
        assertFalse(gone.id in model.state.value.thumbnails)
        assertFalse(gone in model.state.value.photos)
        assertEquals(1, model.state.value.photos.size)
        assertNull(model.state.value.notice)
    }

    @Test fun unsavedAnchorWarnsAgainstDeletingTheOriginal() = runBlocking {
        val (model, _) = modelWithVault()
        platform.allowedAnchorWrites = 1
        model.addSample()!!.join()
        assertEquals(1, model.state.value.photos.size)
        assertEquals(R.string.devvault_error_unsettled, model.state.value.notice)
        assertEquals(ScanProgress(1uL, 1uL, 0uL, 0uL, 0uL), model.finishedScan())
        assertEquals(R.string.devvault_error_unsettled, model.state.value.notice)
        model.close()
    }

    @Test fun refusedPrepareDoesNotEnqueueAnUncommittedPhoto() = runBlocking {
        val (model, _) = modelWithVault()
        platform.allowedAnchorWrites = 0
        model.addSample()!!.join()
        assertTrue(model.state.value.photos.isEmpty())
        assertNull(model.state.value.scan)
        assertEquals(R.string.devvault_error_other, model.state.value.notice)
        model.close()
    }

    @Test fun removingWithAnUnsavedAnchorWarnsAndReflectsTheCommittedCatalog() = runBlocking {
        val (model, _) = modelWithVault()
        model.addSample()!!.join()
        val photo = model.state.value.photos.single()
        model.view(photo)!!.join()
        platform.allowedAnchorWrites = 1
        model.remove(photo)!!.join()
        assertTrue(model.state.value.photos.isEmpty())
        assertNull(model.state.value.viewed)
        assertFalse(photo.id in model.state.value.thumbnails)
        assertNull(model.state.value.scan)
        assertEquals(R.string.devvault_error_unsettled, model.state.value.notice)
    }

    /** Kể cả khi lệnh mở đã rời luồng giao diện mà chưa tới lõi lúc app đóng. */
    @Test fun closingWhileUnlockingLocksTheVaultItself() = runBlocking {
        modelWithVault().first.close()
        for (beforeCore in listOf(true, false)) {
            val vault = SlowVault(vault(), beforeCore)
            val model = model(vault)
            model.open()!!.join()
            val unlocking = model.unlock(password, false)!!
            withContext(Dispatchers.IO) { assertTrue(vault.started.await(30, TimeUnit.SECONDS)) }
            model.close()
            vault.mayFinish.countDown()
            unlocking.join()
            assertEquals(DevVaultUiState(), model.state.value)
            assertFalse("beforeCore=$beforeCore", vault.isUnlocked())
        }
    }

    @Test fun reopeningDuringAnImportDropsTheRestOfTheBatch() = runBlocking {
        val (model, _) = modelWithVault()
        val main = this
        val loads = mutableListOf<Int>()
        model.add(DevVaultImport(3) { index ->
            loads.add(index)
            if (index == 1) {
                main.launch {
                    model.close()
                    model.reopen()
                }.join()
            }
            "ảnh $index".toByteArray()
        })!!.join()
        assertEquals(listOf(0, 1), loads)
        assertEquals(DevVaultPage.Photos, model.state.value.page)
        assertEquals(1, model.state.value.photos.size)
    }

    /** Bộ chọn ảnh che app nên két khóa; ảnh đã chọn chỉ được đọc sau khi mở lại. */
    @Test fun pickedPhotosWaitForTheVaultToBeUnlockedAgain() = runBlocking {
        val (model, _) = modelWithVault()
        var reads = 0
        val picked = DevVaultImport(2) { reads += 1; "ảnh chọn $it".toByteArray() }
        // Kết quả không ai xin, đến lúc két đang mở, thì không được vào két.
        assertNull(model.picked(picked))
        model.pick()
        assertEquals(DevVaultUiState(), model.state.value)
        model.pickRequests.first()
        model.picked(picked)!!.join()
        assertEquals(DevVaultPage.Unlock, model.state.value.page)
        assertEquals(2, model.state.value.pending)
        assertEquals(0, reads)
        model.unlock("sai", false)!!.join()
        assertEquals(2, model.state.value.pending)
        assertEquals(0, reads)
        model.unlock(password, false)!!.join()
        assertEquals(2, model.state.value.photos.size)
        assertEquals(0, model.state.value.pending)

        // Rời app lần nữa thì bỏ lựa chọn cũ, không tự thêm về sau.
        model.close()
        model.picked(picked)!!.join()
        model.close()
        model.reopen()
        assertEquals(2, model.state.value.photos.size)
        assertNull(model.picked(DevVaultImport(0) { null }))
    }

    @Test fun nothingOpensOutsideTheEmulator() = runBlocking {
        val model = DevVaultViewModel({ error("must not be created") }, FakeImages, { "" }, { false }, this)
        assertNull(model.open())
        assertNull(model.picked(DevVaultImport(1) { null }))
        assertEquals(DevVaultUiState(), model.state.value)
    }

    @Test fun openingFailureAllowsRetry() = runBlocking {
        var calls = 0
        val model = DevVaultViewModel({
            if (++calls == 1) throw UnsatisfiedLinkError("fixture")
            vault()
        }, FakeImages, { "" }, { true }, this)
        model.open()!!.join()
        assertNotEquals(DevVaultPage.Opening, model.state.value.page)
        assertFalse(model.state.value.busy)
        assertEquals(R.string.devvault_error_other, model.state.value.notice)
        model.open()!!.join()
        assertEquals(2, calls)
        assertEquals(DevVaultPage.Create, model.state.value.page)
    }

    @Test fun factoryRejectsOutsideEmulatorBeforeRequestingContext() {
        // The JVM has no emulator hardware identifier. Even a caller that
        // directly invokes the native factory cannot obtain the app context.
        var accessed = false
        assertThrows(SecurityException::class.java) {
            devVaultOnThisDevice { accessed = true; error("fixture context unavailable") }
        }
        assertFalse(accessed)
    }

    @Test fun anExistenceCheckFailureAllowsRetry() = runBlocking {
        val raw = vault()
        var calls = 0
        val failing = object : DevVaultInterface by raw {
            override fun exists(): Boolean {
                if (++calls == 1) throw uniffi.duovault_vault_dev.VaultException.Unavailable()
                return false
            }
        }
        val model = model(failing)
        model.open()!!.join()
        assertNotEquals(DevVaultPage.Opening, model.state.value.page)
        assertFalse(model.state.value.busy)
        assertEquals(R.string.devvault_error_other, model.state.value.notice)
        model.open()!!.join()
        assertEquals(2, calls)
        assertEquals(DevVaultPage.Create, model.state.value.page)
    }

    @Test fun closingWhileConstructingRetiresTheReturnedObject() = runBlocking {
        val started = CountDownLatch(1)
        val mayFinish = CountDownLatch(1)
        val raw = vault()
        val locks = java.util.concurrent.atomic.AtomicInteger()
        val tracked = object : DevVaultInterface by raw {
            override fun lock() { locks.incrementAndGet(); raw.lock() }
        }
        val model = DevVaultViewModel({
            started.countDown()
            check(mayFinish.await(30, TimeUnit.SECONDS))
            tracked
        }, FakeImages, { "" }, { true }, this)
        val opening = model.open()!!
        withContext(Dispatchers.IO) { assertTrue(started.await(30, TimeUnit.SECONDS)) }
        model.close()
        mayFinish.countDown()
        opening.join()
        assertEquals(DevVaultUiState(), model.state.value)
        assertEquals(1, locks.get())
    }

    @Test fun cancellingWhileConstructingAlsoRetiresTheReturnedObject() = runBlocking {
        val started = CountDownLatch(1)
        val mayFinish = CountDownLatch(1)
        val raw = vault()
        val locks = java.util.concurrent.atomic.AtomicInteger()
        val tracked = object : DevVaultInterface by raw {
            override fun lock() { locks.incrementAndGet(); raw.lock() }
        }
        val model = DevVaultViewModel({
            started.countDown()
            check(mayFinish.await(30, TimeUnit.SECONDS))
            tracked
        }, FakeImages, { "" }, { true }, this)
        val opening = model.open()!!
        withContext(Dispatchers.IO) { assertTrue(started.await(30, TimeUnit.SECONDS)) }
        opening.cancel()
        mayFinish.countDown()
        opening.join()
        assertNotEquals(DevVaultPage.Opening, model.state.value.page)
        assertEquals(1, locks.get())
    }

    @Test fun aDamagedAnchorOpensReadOnly() = runBlocking {
        val (model, _) = modelWithVault()
        model.addSample()!!.join()
        model.close()
        platform.damagedAnchor = true
        model.reopen()
        assertEquals(DevVaultPage.Photos, model.state.value.page)
        assertTrue(model.state.value.readOnly)
        assertEquals(R.string.devvault_readonly, model.state.value.notice)
        assertEquals(1, model.state.value.photos.size)
        model.addSample()!!.join()
        assertNull(model.remove(model.state.value.photos.single()))
        assertEquals(1, model.state.value.photos.size)
    }

    @Test fun diagnosticStringsDoNotContainPhotoData() {
        val photo = uniffi.duovault_vault_dev.Photo("fixture-id", "fixture-name", 987654321uL, 123456789uL)
        val newPhoto = NewPhoto("fixture-name", byteArrayOf(91, 92, 93), byteArrayOf(51, 52, 53))
        val added = uniffi.duovault_vault_dev.AddedPhoto("fixture-id", true)
        val viewed = DevVaultViewed(photo, FakeImage("fixture-image"))
        val state = DevVaultUiState(photos = listOf(photo), thumbnails = mapOf(photo.id to FakeImage("fixture-image")), viewed = viewed)
        for (value in listOf(photo, newPhoto, added, viewed, state)) {
            val diagnostic = value.toString()
            for (secret in listOf("fixture-id", "fixture-name", "fixture-image", "987654321", "123456789", "91, 92, 93", "51, 52, 53")) {
                assertFalse("Diagnostic redaction", diagnostic.contains(secret))
            }
        }
    }

    @Test fun aMissingNativeLibraryIsReportedNotThrown() = runBlocking {
        val model = DevVaultViewModel({ throw UnsatisfiedLinkError("fake") }, FakeImages, { "" }, { true }, this)
        model.open()!!.join()
        assertEquals(R.string.devvault_error_other, model.state.value.notice)
        assertFalse(model.state.value.busy)
    }
}
