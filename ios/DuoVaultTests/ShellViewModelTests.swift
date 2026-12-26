import SwiftUI
import XCTest
@testable import DuoVault

/// Kiểm tra từng chuyển trạng thái của ShellViewModel, gồm cả chuyển không hợp lệ (no-op).
@MainActor
final class ShellViewModelTests: XCTestCase {
    private func unlockedModel() -> ShellViewModel {
        let model = ShellViewModel()
        model.unlockDemo()
        return model
    }

    func testStartsLockedOnVaultTab() {
        XCTAssertEqual(ShellViewModel().state, .initial)
        XCTAssertTrue(ShellViewModel().state.isLocked)
    }

    func testUnlockDemoOpensVaultContent() {
        let model = ShellViewModel()
        model.unlockDemo()
        XCTAssertEqual(
            model.state,
            ShellState(isLocked: false, tab: .vault, detail: .none, content: .content)
        )
    }

    func testUnlockDemoWhileUnlockedIsNoOp() {
        let model = unlockedModel()
        model.selectTab(.spaces)
        model.unlockDemo()
        XCTAssertEqual(model.state.tab, .spaces)
        XCTAssertFalse(model.state.isLocked)
    }

    func testLockResetsEverything() {
        let model = unlockedModel()
        model.selectTab(.spaces)
        model.openSpaceDetail()
        model.lock()
        XCTAssertEqual(model.state, .initial)
    }

    func testLockWhileLockedIsNoOp() {
        let model = ShellViewModel()
        model.lock()
        XCTAssertEqual(model.state, .initial)
    }

    func testBackgroundLocksAndResetsNavigation() {
        let model = unlockedModel()
        model.selectTab(.spaces)
        model.openSpaceDetail()
        model.scenePhaseChanged(to: .background)
        XCTAssertEqual(model.state, .initial)
    }

    func testInactiveAndActiveKeepUnlockedState() {
        let model = unlockedModel()
        model.selectTab(.spaces)
        model.openSpaceDetail()
        let before = model.state
        model.scenePhaseChanged(to: .inactive)
        model.scenePhaseChanged(to: .active)
        XCTAssertEqual(model.state, before)
    }

    func testSelectTabSwitchesTabs() {
        let model = unlockedModel()
        model.selectTab(.spaces)
        XCTAssertEqual(model.state.tab, .spaces)
        model.selectTab(.settings)
        XCTAssertEqual(model.state.tab, .settings)
        model.selectTab(.vault)
        XCTAssertEqual(model.state.tab, .vault)
    }

    func testSelectTabClearsDetailAndPlaceholder() {
        let model = unlockedModel()
        model.selectTab(.spaces)
        model.openSpaceDetail()
        model.selectTab(.vault)
        XCTAssertEqual(model.state.detail, .none)
        model.showErrorDemo()
        model.selectTab(.spaces)
        XCTAssertEqual(model.state.content, .content)
    }

    func testSelectTabWhileLockedIsNoOp() {
        let model = ShellViewModel()
        model.selectTab(.settings)
        XCTAssertEqual(model.state, .initial)
    }

    func testOpenSpaceDetailFromSpacesContent() {
        let model = unlockedModel()
        model.selectTab(.spaces)
        model.openSpaceDetail()
        XCTAssertEqual(model.state.detail, .space)
    }

    func testOpenSpaceDetailFromOtherTabIsNoOp() {
        let model = unlockedModel()
        model.openSpaceDetail()
        XCTAssertEqual(model.state.detail, .none)
        model.selectTab(.settings)
        model.openSpaceDetail()
        XCTAssertEqual(model.state.detail, .none)
    }

    func testOpenSpaceDetailFromPlaceholderIsNoOp() {
        let model = unlockedModel()
        model.selectTab(.spaces)
        model.showEmptyDemo()
        model.openSpaceDetail()
        XCTAssertEqual(model.state.detail, .none)
    }

    func testOpenQuotaFromSettings() {
        let model = unlockedModel()
        model.selectTab(.settings)
        model.openQuota()
        XCTAssertEqual(model.state.detail, .quota)
    }

    func testOpenQuotaFromOtherTabIsNoOp() {
        let model = unlockedModel()
        model.openQuota()
        XCTAssertEqual(model.state.detail, .none)
        model.selectTab(.spaces)
        model.openQuota()
        XCTAssertEqual(model.state.detail, .none)
    }

    func testCloseDetailReturnsToTab() {
        let model = unlockedModel()
        model.selectTab(.settings)
        model.openQuota()
        model.closeDetail()
        XCTAssertEqual(model.state.detail, .none)
        XCTAssertEqual(model.state.tab, .settings)
    }

    func testCloseDetailWithoutDetailIsNoOp() {
        let model = unlockedModel()
        model.closeDetail()
        XCTAssertEqual(model.state.detail, .none)
        XCTAssertFalse(model.state.isLocked)
    }

    func testShowEmptyAndErrorDemoOnListTabs() {
        let model = unlockedModel()
        model.showEmptyDemo()
        XCTAssertEqual(model.state.content, .empty)
        model.showErrorDemo()
        XCTAssertEqual(model.state.content, .error)
        model.selectTab(.spaces)
        model.showEmptyDemo()
        XCTAssertEqual(model.state.content, .empty)
        model.showErrorDemo()
        XCTAssertEqual(model.state.content, .error)
    }

    func testShowPlaceholderOnSettingsIsNoOp() {
        let model = unlockedModel()
        model.selectTab(.settings)
        model.showEmptyDemo()
        XCTAssertEqual(model.state.content, .content)
        model.showErrorDemo()
        XCTAssertEqual(model.state.content, .content)
    }

    func testShowPlaceholderInDetailIsNoOp() {
        let model = unlockedModel()
        model.selectTab(.spaces)
        model.openSpaceDetail()
        model.showEmptyDemo()
        XCTAssertEqual(model.state.content, .content)
        model.showErrorDemo()
        XCTAssertEqual(model.state.content, .content)
    }

    func testShowPlaceholderWhileLockedIsNoOp() {
        let model = ShellViewModel()
        model.showEmptyDemo()
        XCTAssertEqual(model.state, .initial)
        model.showErrorDemo()
        XCTAssertEqual(model.state, .initial)
    }

    func testRestoreDemoContentExitsEmptyAndError() {
        let model = unlockedModel()
        model.showEmptyDemo()
        model.restoreDemoContent()
        XCTAssertEqual(model.state.content, .content)
        model.showErrorDemo()
        model.restoreDemoContent()
        XCTAssertEqual(model.state.content, .content)
    }

    func testRestoreDemoContentInContentIsNoOp() {
        let model = unlockedModel()
        model.selectTab(.spaces)
        model.restoreDemoContent()
        XCTAssertEqual(model.state.tab, .spaces)
        XCTAssertEqual(model.state.content, .content)
    }

    func testFullJourneyLockUnlockDetailQuotaRelock() {
        let model = ShellViewModel()
        model.unlockDemo()
        model.selectTab(.spaces)
        model.openSpaceDetail()
        model.closeDetail()
        model.selectTab(.settings)
        model.openQuota()
        model.lock()
        XCTAssertEqual(model.state, .initial)
        model.unlockDemo()
        XCTAssertEqual(model.state.tab, .vault)
        XCTAssertEqual(model.state.content, .content)
    }

    func testOpenSpaceDetailFromErrorIsNoOp() {
        let model = unlockedModel()
        model.selectTab(.spaces)
        model.showErrorDemo()
        model.openSpaceDetail()
        XCTAssertEqual(model.state.detail, .none)
        XCTAssertEqual(model.state.content, .error)
    }

    func testReopeningDetailWhileInDetailIsNoOp() {
        let model = unlockedModel()
        model.selectTab(.spaces)
        model.openSpaceDetail()
        model.openSpaceDetail()
        XCTAssertEqual(model.state.detail, .space)
        model.selectTab(.settings)
        model.openQuota()
        model.openQuota()
        XCTAssertEqual(model.state.detail, .quota)
    }

    func testOpenOtherDetailWhileInDetailIsNoOp() {
        let model = unlockedModel()
        model.selectTab(.spaces)
        model.openSpaceDetail()
        model.openQuota()
        XCTAssertEqual(model.state.detail, .space)
        model.selectTab(.settings)
        model.openQuota()
        model.openSpaceDetail()
        XCTAssertEqual(model.state.detail, .quota)
    }

    func testCloseDetailWhileLockedIsNoOp() {
        let model = ShellViewModel()
        model.closeDetail()
        XCTAssertEqual(model.state, .initial)
    }

    func testRestoreDemoContentWhileLockedIsNoOp() {
        let model = ShellViewModel()
        model.restoreDemoContent()
        XCTAssertEqual(model.state, .initial)
    }

    func testRestoreDemoContentInDetailKeepsDetail() {
        let model = unlockedModel()
        model.selectTab(.spaces)
        model.openSpaceDetail()
        model.restoreDemoContent()
        XCTAssertEqual(model.state.detail, .space)
        XCTAssertEqual(model.state.content, .content)
    }

    func testReselectingSameTabClearsDetailAndPlaceholder() {
        let model = unlockedModel()
        model.selectTab(.spaces)
        model.openSpaceDetail()
        model.selectTab(.spaces)
        XCTAssertEqual(model.state.tab, .spaces)
        XCTAssertEqual(model.state.detail, .none)
        model.showEmptyDemo()
        model.selectTab(.spaces)
        XCTAssertEqual(model.state.content, .content)
    }

    func testLockFromPlaceholderResetsEverything() {
        let model = unlockedModel()
        model.showErrorDemo()
        model.lock()
        XCTAssertEqual(model.state, .initial)
        model.unlockDemo()
        XCTAssertEqual(model.state.content, .content)
    }

    func testShowPlaceholderInQuotaDetailIsNoOp() {
        let model = unlockedModel()
        model.selectTab(.settings)
        model.openQuota()
        model.showEmptyDemo()
        model.showErrorDemo()
        XCTAssertEqual(model.state.detail, .quota)
        XCTAssertEqual(model.state.content, .content)
    }
}
