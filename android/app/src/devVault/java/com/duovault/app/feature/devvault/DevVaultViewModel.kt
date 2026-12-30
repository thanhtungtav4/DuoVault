package com.duovault.app.feature.devvault

import androidx.annotation.MainThread
import androidx.annotation.StringRes
import androidx.compose.ui.graphics.ImageBitmap
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.ViewModelProvider.AndroidViewModelFactory.Companion.APPLICATION_KEY
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import com.duovault.app.R
import com.duovault.app.feature.devlogin.devOtpEmulatorAvailable
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.duovault_vault_dev.DevVaultInterface
import uniffi.duovault_vault_dev.OpenedVault
import uniffi.duovault_vault_dev.Photo
import uniffi.duovault_vault_dev.ScanProgress
import uniffi.duovault_vault_dev.VaultException

internal sealed interface DevVaultPage {
    data object Closed : DevVaultPage
    data object Opening : DevVaultPage
    data object OpenFailed : DevVaultPage
    data object Create : DevVaultPage

    /** Hiện đúng một lần, ngay sau khi tạo két. Không phải data class để `toString` không lộ khóa. */
    class RecoveryKey(val key: String) : DevVaultPage
    data object Unlock : DevVaultPage
    data object Photos : DevVaultPage
}

/** [image] là `null` khi còn đang giải mã. */
internal data class DevVaultViewed(val photo: Photo, val image: ImageBitmap? = null) {
    override fun toString() = "DevVaultViewed(<redacted>)"
}

internal data class DevVaultUiState(
    val page: DevVaultPage = DevVaultPage.Closed,
    val photos: List<Photo> = emptyList(),
    val thumbnails: Map<String, ImageBitmap> = emptyMap(),
    val viewed: DevVaultViewed? = null,
    val busy: Boolean = false,
    val readOnly: Boolean = false,
    val scan: ScanProgress? = null,
    val unreadableAtOpen: Boolean = false,
    @StringRes val notice: Int? = null,
    /** Số ảnh đã chọn, đợi mở két để thêm. */
    val pending: Int = 0,
) {
    override fun toString() = "DevVaultUiState(<redacted>)"
}

internal val ScanProgress.checking get() = checked + unavailable < total

/** Đọc từng ảnh một để không giữ cả loạt ảnh gốc trong bộ nhớ. */
internal class DevVaultImport(val count: Int, val load: suspend (Int) -> ByteArray?)

/**
 * Két thử: ảnh giả được mã hóa thật bằng lõi Rust. Tách khỏi khung demo và không đổi
 * trạng thái khóa của nó. Chỉ gọi trên luồng giao diện.
 */
internal class DevVaultViewModel(
    private val makeVault: () -> DevVaultInterface,
    private val images: DevVaultImages,
    private val photoName: (Int) -> String,
    private val available: () -> Boolean = ::devOtpEmulatorAvailable,
    private val injectedScope: CoroutineScope? = null,
    private val worker: CoroutineDispatcher = Dispatchers.IO,
) : ViewModel() {
    private val _state = MutableStateFlow(DevVaultUiState())
    val state: StateFlow<DevVaultUiState> = _state.asStateFlow()
    val isVisible: StateFlow<Boolean> by lazy {
        state.map { it.page != DevVaultPage.Closed }.stateIn(viewModelScope, SharingStarted.Eagerly, false)
    }

    private val picks = Channel<Unit>(Channel.CONFLATED)
    val pickRequests: Flow<Unit> = picks.receiveAsFlow()

    private var vault: DevVaultInterface? = null

    /** Đổi mỗi lần đóng: kết quả của lần mở trước không được hiện lên lần sau. */
    private var generation = 0

    /**
     * Phiên của lõi, lấy lúc mở. Việc rời luồng giao diện mà tới lõi sau khi đã khóa
     * thì mang số cũ và bị từ chối.
     */
    private var vaultSession = 0uL
    private var scanning: Job? = null
    private var inventory = 0
    private var pending: DevVaultImport? = null

    @MainThread fun canOpen() = available()

    @MainThread fun open(): Job? {
        if ((page != DevVaultPage.Closed && page != DevVaultPage.OpenFailed) || !available()) return null
        _state.update { it.copy(page = DevVaultPage.Opening, busy = true, notice = null) }
        val started = generation
        return start {
            // A dispatcher handoff can be cancelled after the native object
            // was created but before its result reached Main. Keep ownership
            // in a separate slot until Main has actually adopted it.
            val unclaimed = AtomicReference<DevVaultInterface?>()
            try {
                val made = vault?.let { Result.success(it) } ?: withContext(worker) {
                    attempt { makeVault().also(unclaimed::set) }
                }
                if (started != generation) return@start
                _state.update { it.copy(busy = false) }
                val opened = made.getOrElse { return@start openingFailed(explain(it)) }
                val session = attempt(opened::session).getOrElse {
                    if (vault === opened) {
                        vault = null
                        unclaimed.set(opened)
                    }
                    return@start openingFailed(explain(it))
                }
                vault = opened
                vaultSession = session
                unclaimed.set(null)
                val exists = run { vault, _ -> vault.exists() }
                if (started != generation) return@start
                if (exists == null) {
                    openingFailed(_state.value.notice ?: R.string.devvault_error_other)
                } else {
                    show(if (exists) DevVaultPage.Unlock else DevVaultPage.Create)
                }
            } finally {
                unclaimed.getAndSet(null)?.let { stale ->
                    // A close (or coroutine cancellation) won: the returned
                    // object must be locked before its handle is discarded.
                    try {
                        attempt(stale::lock)
                    } finally {
                        attempt { (stale as? AutoCloseable)?.close() }
                    }
                }
                if (started == generation && page == DevVaultPage.Opening) {
                    openingFailed(R.string.devvault_error_other)
                }
            }
        }
    }

    /** Khóa và quên mọi thứ đang hiện. Gọi khi app rời màn hình. */
    @MainThread fun close() {
        if (page == DevVaultPage.Closed) return
        generation += 1
        vault?.lock()
        scanning?.cancel()
        scanning = null
        pending = null
        _state.value = DevVaultUiState()
    }

    @MainThread fun create(password: String, confirmation: String): Job? {
        if (page != DevVaultPage.Create) return null
        if (password.codePointCount(0, password.length) < MINIMUM_PASSWORD_LENGTH) {
            notify(R.string.devvault_error_short)
            return null
        }
        if (password != confirmation) {
            notify(R.string.devvault_error_mismatch)
            return null
        }
        return start {
            val recovery = run { vault, session -> vault.create(session, password) } ?: return@start
            show(DevVaultPage.RecoveryKey(recovery))
        }
    }

    @MainThread fun recoveryKeySaved(): Job? {
        if (page !is DevVaultPage.RecoveryKey) return null
        return start { showPhotos() }
    }

    @MainThread fun unlock(secret: String, isRecoveryKey: Boolean): Job? {
        if (page != DevVaultPage.Unlock) return null
        return start {
            val opened: OpenedVault = run { vault, session ->
                if (isRecoveryKey) vault.unlockWithRecovery(session, secret) else vault.unlock(session, secret)
            } ?: return@start
            _state.update { it.copy(readOnly = opened.readOnly, unreadableAtOpen = opened.unreadableFiles > 0uL) }
            val started = generation
            showPhotos()
            if (started != generation) return@start
            val waiting = pending
            pending = null
            _state.update { it.copy(pending = 0) }
            if (opened.readOnly) {
                notify(R.string.devvault_readonly)
            }
            if (waiting != null) import(waiting)
        }
    }

    /** Khóa két rồi nhờ [DevVaultPicker] mở bộ chọn ảnh của hệ thống. */
    @MainThread fun pick() {
        if (page != DevVaultPage.Photos || _state.value.busy || _state.value.readOnly) return
        close()
        picks.trySend(Unit)
    }

    @MainThread fun add(photos: DevVaultImport): Job? {
        if (page != DevVaultPage.Photos) return null
        return start { import(photos) }
    }

    /**
     * Ảnh từ bộ chọn của hệ thống. [pick] đã khóa két; giữ lại các ảnh
     * đã chọn (chỉ địa chỉ, chưa đọc) và đợi mở két. Không có thời gian ân hạn.
     */
    @MainThread fun picked(photos: DevVaultImport): Job? {
        if (photos.count == 0) return null
        if (page != DevVaultPage.Closed || !available()) return null
        val opening = open()
        pending = photos
        _state.update { it.copy(pending = photos.count) }
        return opening
    }

    @MainThread fun addSample(): Job? {
        val number = _state.value.photos.size
        return add(DevVaultImport(1) { images.sample(number) })
    }

    @MainThread fun view(photo: Photo): Job? {
        val current = _state.value
        if (page != DevVaultPage.Photos || current.viewed != null || current.busy) return null
        _state.update { it.copy(viewed = DevVaultViewed(photo)) }
        return start {
            val started = generation
            val image = run { vault, session ->
                images.decode(vault.photo(session, photo.id), VIEWER_PIXELS) ?: throw VaultException.Damaged()
            }
            if (started != generation || _state.value.viewed?.photo != photo) return@start
            _state.update { it.copy(viewed = image?.let { shown -> DevVaultViewed(photo, shown) }) }
        }
    }

    @MainThread fun closeViewer() = _state.update { it.copy(viewed = null) }

    @MainThread fun remove(photo: Photo): Job? {
        if (page != DevVaultPage.Photos || _state.value.readOnly) return null
        return start {
            val removed = run { vault, session -> vault.remove(session, photo.id) } ?: return@start
            val started = generation
            _state.update { it.copy(viewed = null, thumbnails = it.thumbnails - photo.id) }
            showPhotos()
            if (started == generation && !removed.settled) notify(R.string.devvault_error_unsettled)
        }
    }

    /** Một phiên cho cả loạt: khóa rồi mở lại giữa chừng thì phần còn lại bỏ. */
    private suspend fun import(photos: DevVaultImport) {
        if (_state.value.readOnly || _state.value.busy) return
        val started = generation
        repeat(photos.count) { index ->
            val name = photoName(_state.value.photos.size + 1)
            _state.update { it.copy(busy = true) }
            val photo = withContext(worker) {
                attempt { photos.load(index)?.let { images.prepare(it, name) } }.getOrNull()
            }
            if (started != generation) return
            _state.update { it.copy(busy = false) }
            if (photo == null) return notify(R.string.devvault_error_unreadable)
            val added = run { vault, session -> vault.addPhoto(session, photo) } ?: return
            showPhotos()
            if (started != generation) return
            if (!added.settled) notify(R.string.devvault_error_unsettled)
        }
    }

    private suspend fun showPhotos() {
        val photos = run { vault, session -> vault.photos(session) } ?: return
        inventory += 1
        val initial = if (photos.isEmpty()) null else ScanProgress(photos.size.toULong(), 0uL, 0uL, 0uL, 0uL)
        _state.update { it.copy(photos = photos, page = DevVaultPage.Photos, scan = initial) }
        if (initial != null && scanning?.isActive != true) scanning = start { scanPhotos() }
        val started = generation
        val version = inventory
        for (photo in photos.filter { it.id !in _state.value.thumbnails }) {
            // Một ảnh hỏng không được giấu những ảnh còn lại.
            val small = background { vault, session -> images.decode(vault.thumbnail(session, photo.id), THUMBNAIL_PIXELS) }
            if (started != generation || version != inventory) return
            small.getOrNull()?.let { image -> _state.update { it.copy(thumbnails = it.thumbnails + (photo.id to image)) } }
        }
    }

    /** Một worker mỗi phiên. Quét không chiếm busy và không ghi đè cảnh báo của thao tác khác. */
    private suspend fun scanPhotos() {
        val started = generation
        while (started == generation) {
            val previous = _state.value.scan ?: return
            val version = inventory
            val step = background { vault, session -> vault.scanStep(session) }
            if (started != generation) return
            // Lõi đã cập nhật hàng đợi theo lần thêm/xóa. Bỏ số đếm trả về trước lúc đó.
            if (version != inventory) continue
            val progress = step.getOrElse {
                if (it is VaultException.Locked) return
                previous.copy(unavailable = previous.total - previous.checked)
            }
            if (progress.total != previous.total) return
            _state.update { it.copy(scan = progress, unreadableAtOpen = it.unreadableAtOpen && progress.checking) }
            if (!progress.checking) return
        }
    }

    /** Chạy ngoài luồng giao diện. `null` khi lỗi, hoặc khi két đã đóng trong lúc chờ. */
    private suspend fun <T : Any> run(work: (DevVaultInterface, ULong) -> T): T? {
        if (_state.value.busy) return null
        val started = generation
        _state.update { it.copy(busy = true, notice = null) }
        val result = background(work)
        if (started != generation) return null
        _state.update { it.copy(busy = false) }
        return result.getOrElse {
            notify(explain(it))
            null
        }
    }

    private suspend fun <T> background(work: (DevVaultInterface, ULong) -> T): Result<T> {
        val vault = vault ?: return Result.failure(VaultException.Locked())
        val session = vaultSession
        return withContext(worker) { attempt { work(vault, session) } }
    }

    private fun start(work: suspend () -> Unit): Job =
        (injectedScope ?: viewModelScope).launch(start = CoroutineStart.UNDISPATCHED) { work() }

    private val page get() = _state.value.page
    private fun show(page: DevVaultPage) = _state.update { it.copy(page = page) }
    private fun notify(@StringRes notice: Int) = _state.update { it.copy(notice = notice) }
    private fun openingFailed(@StringRes notice: Int) {
        pending = null
        _state.value = DevVaultUiState(page = DevVaultPage.OpenFailed, notice = notice)
    }

    override fun onCleared() {
        close()
        (vault as? AutoCloseable)?.close()
        super.onCleared()
    }

    internal companion object {
        const val MINIMUM_PASSWORD_LENGTH = 8
        const val THUMBNAIL_PIXELS = 400
        const val VIEWER_PIXELS = 3_000

        @StringRes private fun explain(error: Throwable): Int = when (error) {
            is VaultException.WrongPassword -> R.string.devvault_error_wrong_password
            is VaultException.StorageFull -> R.string.devvault_error_storage_full
            is VaultException.Damaged, is VaultException.NotFound -> R.string.devvault_error_damaged
            is VaultException.RolledBack -> R.string.devvault_error_rolled_back
            is VaultException.DeviceKeysMissing -> R.string.devvault_error_device_keys_missing
            is VaultException.ReopenRequired -> R.string.devvault_error_reopen_required
            is VaultException.InvalidInput -> R.string.devvault_error_invalid_input
            is VaultException.ReadOnly -> R.string.devvault_readonly
            else -> R.string.devvault_error_other
        }

        /** Thiếu thư viện native là [LinkageError], hết bộ nhớ vì ảnh quá lớn là [OutOfMemoryError]. */
        private inline fun <T> attempt(work: () -> T): Result<T> = try {
            Result.success(work())
        } catch (error: CancellationException) {
            throw error
        } catch (error: Exception) {
            Result.failure(error)
        } catch (error: LinkageError) {
            Result.failure(error)
        } catch (error: OutOfMemoryError) {
            Result.failure(error)
        }
    }
}

internal val devVaultFactory: ViewModelProvider.Factory = viewModelFactory {
    initializer {
        val app = checkNotNull(this[APPLICATION_KEY])
        DevVaultViewModel(
            makeVault = { devVaultOnThisDevice { app } },
            images = AndroidDevVaultImages,
            photoName = { app.getString(R.string.devvault_photo_name, it) },
        )
    }
}
