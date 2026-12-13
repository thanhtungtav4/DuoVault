import Foundation

/// Trạng thái màn hình chính. Tạm thời chỉ mô phỏng khóa/mở; két thật thuộc mốc M1.
@MainActor
final class HomeViewModel: ObservableObject {
    enum State: Equatable {
        case locked
        case unlocked
    }

    @Published private(set) var state: State = .locked

    func toggleLock() {
        state = (state == .locked) ? .unlocked : .locked
    }
}
