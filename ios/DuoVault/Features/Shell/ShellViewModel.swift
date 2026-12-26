import SwiftUI

/// Tab chính của khung ứng dụng. Điều hướng tự viết bằng trạng thái, không dùng thư viện.
enum ShellTab: Equatable, Sendable {
    case vault
    case spaces
    case settings
}

/// Màn chi tiết phủ lên tab hiện tại.
enum ShellDetail: Equatable, Sendable {
    case none
    case space
    case quota
}

/// Trạng thái nội dung của tab danh sách (Két/Space).
enum ShellContentState: Equatable, Sendable {
    case content
    case empty
    case error
}

/// Toàn bộ trạng thái điều hướng: khóa/mở × tab × chi tiết × nội dung.
/// Chỉ nằm trong bộ nhớ, không lưu bền; mở app luôn bắt đầu ở trạng thái khóa.
struct ShellState: Equatable, Sendable {
    var isLocked: Bool
    var tab: ShellTab
    var detail: ShellDetail
    var content: ShellContentState

    static let initial = ShellState(
        isLocked: true,
        tab: .vault,
        detail: .none,
        content: .content
    )
}

/// ViewModel duy nhất của khung mobile (bản demo, dữ liệu giả).
/// Chuyển trạng thái không hợp lệ là no-op để giao diện không tự suy diễn.
@MainActor
final class ShellViewModel: ObservableObject {
    @Published private(set) var state: ShellState = .initial

    /// Mở két demo từ cổng khóa; luôn vào tab Két với nội dung mẫu.
    func unlockDemo() {
        guard state.isLocked else { return }
        state = ShellState(isLocked: false, tab: .vault, detail: .none, content: .content)
    }

    /// Khóa lại và đặt lại toàn bộ điều hướng về mặc định.
    func lock() {
        guard !state.isLocked else { return }
        state = .initial
    }

    /// FR-02, FR-09: khóa ngay khi vào nền; tiếp tục phải mở két lại. Spec không nêu
    /// thời gian ân hạn nên không có. `.inactive` (Control Center, cuộc gọi) chỉ che, không khóa.
    func scenePhaseChanged(to phase: ScenePhase) {
        if phase == .background { lock() }
    }

    /// Chọn tab; rời màn chi tiết và trạng thái rỗng/lỗi của tab trước.
    func selectTab(_ tab: ShellTab) {
        guard !state.isLocked else { return }
        state.tab = tab
        state.detail = .none
        state.content = .content
    }

    /// Chỉ thẻ Space đang hoạt động của chủ sở hữu mới mở được chi tiết;
    /// điều kiện đó do giao diện quyết định, ViewModel giữ cổng theo tab/nội dung.
    func openSpaceDetail() {
        guard !state.isLocked, state.tab == .spaces,
              state.detail == .none, state.content == .content else { return }
        state.detail = .space
    }

    /// Mở màn gói/dung lượng từ hàng Cài đặt tương ứng.
    func openQuota() {
        guard !state.isLocked, state.tab == .settings,
              state.detail == .none, state.content == .content else { return }
        state.detail = .quota
    }

    /// Quay lại từ màn chi tiết về tab đang chọn.
    func closeDetail() {
        guard !state.isLocked, state.detail != .none else { return }
        state.detail = .none
    }

    /// Vào trạng thái rỗng bằng chip Demo (chỉ tab danh sách, không ở màn chi tiết).
    func showEmptyDemo() {
        guard canShowPlaceholder else { return }
        state.content = .empty
    }

    /// Vào trạng thái lỗi bằng chip Demo (chỉ tab danh sách, không ở màn chi tiết).
    func showErrorDemo() {
        guard canShowPlaceholder else { return }
        state.content = .error
    }

    /// Hành động chính của màn rỗng/lỗi: quay về nội dung mẫu.
    func restoreDemoContent() {
        guard !state.isLocked, state.content != .content else { return }
        state.content = .content
    }

    private var canShowPlaceholder: Bool {
        !state.isLocked && state.detail == .none && state.tab != .settings
    }
}
