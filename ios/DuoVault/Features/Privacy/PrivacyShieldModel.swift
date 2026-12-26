import SwiftUI

/// Lý do đang che nội dung.
enum PrivacyCover: Equatable, Sendable {
    /// Scene không active: app switcher, Control Center, cuộc gọi đến…
    case inactive
    /// Màn hình đang được ghi hoặc phản chiếu.
    case captured
    /// Vừa nhận tín hiệu chụp màn hình, chờ người dùng xác nhận.
    case screenshot
}

/// Trạng thái thu màn hình và tín hiệu chụp, chỉ nằm trong bộ nhớ của máy này (FR-10).
/// Chưa báo chủ space hay tạm khóa thành viên: phần đó cần máy chủ.
@MainActor
final class PrivacyShieldModel: ObservableObject {
    @Published private(set) var isCaptured: Bool
    /// Sự kiện cục bộ: đã nhận tín hiệu chụp lúc két đang mở và chưa được xác nhận.
    @Published private(set) var hasPendingScreenshot = false

    private let readIsCaptured: @MainActor () -> Bool

    init(readIsCaptured: @escaping @MainActor () -> Bool) {
        self.readIsCaptured = readIsCaptured
        isCaptured = readIsCaptured()
    }

    func refreshCaptureState() {
        let current = readIsCaptured()
        if current != isCaptured { isCaptured = current }
    }

    /// Tín hiệu đến sau khi ảnh đã lưu. Chỉ ghi nhận khi nội dung có thể đã nằm trong ảnh:
    /// két đang mở và chưa bị che vì ghi màn hình.
    func screenshotTaken(isUnlocked: Bool) {
        guard isUnlocked, !isCaptured, !readIsCaptured() else { return }
        hasPendingScreenshot = true
    }

    func acknowledgeScreenshot() {
        hasPendingScreenshot = false
    }

    /// Hàm của trạng thái hiện tại, gọi thẳng trong `body` để lớp che có mặt ngay ở
    /// lần vẽ đầu tiên sau khi scene đổi pha, không trễ thêm một nhịp cập nhật.
    func cover(scenePhase: ScenePhase, isUnlocked: Bool) -> PrivacyCover? {
        guard scenePhase == .active else { return .inactive }
        guard isUnlocked else { return nil }
        // Screen-change notification may arrive after the first active frame.
        // Read the live screen state too; a stale captured state stays covered
        // until the next refresh rather than opening briefly.
        if isCaptured || readIsCaptured() { return .captured }
        return hasPendingScreenshot ? .screenshot : nil
    }
}
