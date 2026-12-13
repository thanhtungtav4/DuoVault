import XCTest
@testable import DuoVault

final class HomeViewModelTests: XCTestCase {
    @MainActor
    func testStartsLocked() {
        XCTAssertEqual(HomeViewModel().state, .locked)
    }

    @MainActor
    func testToggleLockAlternates() {
        let model = HomeViewModel()
        model.toggleLock()
        XCTAssertEqual(model.state, .unlocked)
        model.toggleLock()
        XCTAssertEqual(model.state, .locked)
    }
}
