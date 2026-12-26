import XCTest
@testable import DuoVault

/// FR-02/FR-09 auto-lock: background locks immediately with no grace period,
/// inactive only covers (privacy shield), and re-entry needs a fresh unlock.
@MainActor
final class AutoLockTests: XCTestCase {
    func testBackgroundLocksAndResetsNavigation() {
        let model = ShellViewModel()
        model.unlockDemo()
        model.selectTab(.spaces)
        model.scenePhaseChanged(to: .background)
        XCTAssertEqual(model.state, .initial)
    }

    func testInactiveDoesNotLock() {
        let model = ShellViewModel()
        model.unlockDemo()
        model.scenePhaseChanged(to: .inactive)
        XCTAssertFalse(model.state.isLocked)
    }

    func testForegroundAfterBackgroundStaysLockedUntilUnlock() {
        let model = ShellViewModel()
        model.unlockDemo()
        model.scenePhaseChanged(to: .background)
        model.scenePhaseChanged(to: .active)
        XCTAssertTrue(model.state.isLocked)
        model.unlockDemo()
        XCTAssertFalse(model.state.isLocked)
    }

    func testBackgroundWhileLockedIsNoOp() {
        let model = ShellViewModel()
        model.scenePhaseChanged(to: .background)
        XCTAssertEqual(model.state, .initial)
    }
}
