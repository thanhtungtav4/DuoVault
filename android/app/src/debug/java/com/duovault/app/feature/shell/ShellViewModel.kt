package com.duovault.app.feature.shell

import androidx.lifecycle.ViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Tab chính của khung ứng dụng. Điều hướng tự viết bằng trạng thái, không dùng thư viện. */
enum class ShellTab { VAULT, SPACES, SETTINGS }

/** Màn chi tiết phủ lên tab hiện tại. */
enum class ShellDetail { NONE, SPACE, QUOTA }

/** Trạng thái nội dung của tab danh sách (Két/Space). */
enum class ShellContentState { CONTENT, EMPTY, ERROR }

/**
 * Toàn bộ trạng thái điều hướng: khóa/mở × tab × chi tiết × nội dung.
 * Chỉ nằm trong bộ nhớ, không lưu bền; mở app luôn bắt đầu ở trạng thái khóa.
 */
data class ShellState(
    val isLocked: Boolean,
    val tab: ShellTab,
    val detail: ShellDetail,
    val content: ShellContentState,
) {
    companion object {
        val INITIAL = ShellState(
            isLocked = true,
            tab = ShellTab.VAULT,
            detail = ShellDetail.NONE,
            content = ShellContentState.CONTENT,
        )
    }
}

/**
 * ViewModel duy nhất của khung mobile (bản demo, dữ liệu giả).
 * Chuyển trạng thái không hợp lệ là no-op để giao diện không tự suy diễn.
 */
class ShellViewModel : ViewModel() {
    private val _state = MutableStateFlow(ShellState.INITIAL)
    val state: StateFlow<ShellState> = _state.asStateFlow()
    private val _privacyCovered = MutableStateFlow(true)
    val privacyCovered: StateFlow<Boolean> = _privacyCovered.asStateFlow()

    fun onActivityResumed() { _privacyCovered.value = false }
    fun onActivityPaused() { _privacyCovered.value = true }


    /** Mở két demo từ cổng khóa; luôn vào tab Két với nội dung mẫu. */
    fun unlockDemo() {
        if (_privacyCovered.value || !_state.value.isLocked) return
        _state.value = ShellState(
            isLocked = false,
            tab = ShellTab.VAULT,
            detail = ShellDetail.NONE,
            content = ShellContentState.CONTENT,
        )
    }

    /** Khóa lại và đặt lại toàn bộ điều hướng về mặc định. */
    fun lock() {
        if (_state.value.isLocked) return
        _state.value = ShellState.INITIAL
    }

    /**
     * FR-02, FR-09: khóa ngay khi app rời màn hình; tiếp tục phải mở két lại.
     * Spec không nêu thời gian ân hạn nên không có. Đổi cấu hình (ví dụ xoay máy)
     * cũng dừng Activity nhưng app không rời màn hình, nên giữ nguyên.
     */
    fun onActivityStopped(isChangingConfigurations: Boolean) {
        onActivityPaused()
        if (!isChangingConfigurations) lock()
    }

    /** Chọn tab; rời màn chi tiết và trạng thái rỗng/lỗi của tab trước. */
    fun selectTab(tab: ShellTab) {
        val current = _state.value
        if (current.isLocked) return
        _state.value = current.copy(
            tab = tab,
            detail = ShellDetail.NONE,
            content = ShellContentState.CONTENT,
        )
    }

    /**
     * Chỉ thẻ Space đang hoạt động của chủ sở hữu mới mở được chi tiết;
     * điều kiện đó do giao diện quyết định, ViewModel giữ cổng theo tab/nội dung.
     */
    fun openSpaceDetail() {
        val current = _state.value
        if (current.isLocked || current.tab != ShellTab.SPACES ||
            current.detail != ShellDetail.NONE ||
            current.content != ShellContentState.CONTENT
        ) {
            return
        }
        _state.value = current.copy(detail = ShellDetail.SPACE)
    }

    /** Mở màn gói/dung lượng từ hàng Cài đặt tương ứng. */
    fun openQuota() {
        val current = _state.value
        if (current.isLocked || current.tab != ShellTab.SETTINGS ||
            current.detail != ShellDetail.NONE ||
            current.content != ShellContentState.CONTENT
        ) {
            return
        }
        _state.value = current.copy(detail = ShellDetail.QUOTA)
    }

    /** Quay lại từ màn chi tiết về tab đang chọn. */
    fun closeDetail() {
        val current = _state.value
        if (current.isLocked || current.detail == ShellDetail.NONE) return
        _state.value = current.copy(detail = ShellDetail.NONE)
    }

    /** Vào trạng thái rỗng bằng chip Demo (chỉ tab danh sách, không ở màn chi tiết). */
    fun showEmptyDemo() {
        if (!canShowPlaceholder()) return
        _state.value = _state.value.copy(content = ShellContentState.EMPTY)
    }

    /** Vào trạng thái lỗi bằng chip Demo (chỉ tab danh sách, không ở màn chi tiết). */
    fun showErrorDemo() {
        if (!canShowPlaceholder()) return
        _state.value = _state.value.copy(content = ShellContentState.ERROR)
    }

    /** Hành động chính của màn rỗng/lỗi: quay về nội dung mẫu. */
    fun restoreDemoContent() {
        val current = _state.value
        if (current.isLocked || current.content == ShellContentState.CONTENT) return
        _state.value = current.copy(content = ShellContentState.CONTENT)
    }

    private fun canShowPlaceholder(): Boolean {
        val current = _state.value
        return !current.isLocked && current.detail == ShellDetail.NONE &&
            current.tab != ShellTab.SETTINGS
    }
}
