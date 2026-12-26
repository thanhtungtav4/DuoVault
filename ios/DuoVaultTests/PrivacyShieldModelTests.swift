import SwiftUI
import XCTest
@testable import DuoVault

@MainActor
final class PrivacyShieldModelTests: XCTestCase {
    private final class FakeScreen {
        var isCaptured = false
    }

    private let screen = FakeScreen()

    private func makeModel(isCaptured: Bool = false) -> PrivacyShieldModel {
        let screen = screen
        screen.isCaptured = isCaptured
        return PrivacyShieldModel(readIsCaptured: { screen.isCaptured })
    }

    func testNoCoverWhenActiveAndNothingDetected() {
        let model = makeModel()
        XCTAssertNil(model.cover(scenePhase: .active, isUnlocked: true))
        XCTAssertNil(model.cover(scenePhase: .active, isUnlocked: false))
    }

    func testCoversWheneverSceneIsNotActive() {
        let model = makeModel()
        for phase in [ScenePhase.inactive, .background] {
            XCTAssertEqual(model.cover(scenePhase: phase, isUnlocked: true), .inactive)
            XCTAssertEqual(model.cover(scenePhase: phase, isUnlocked: false), .inactive)
        }
    }

    func testLiveCaptureIsCoveredBeforeNotificationRefreshesModel() {
        let model = makeModel()
        screen.isCaptured = true
        XCTAssertFalse(model.isCaptured)
        XCTAssertEqual(model.cover(scenePhase: .active, isUnlocked: true), .captured)
        model.screenshotTaken(isUnlocked: true)
        XCTAssertFalse(model.hasPendingScreenshot)
    }

    func testCaptureAlreadyRunningAtLaunchIsCovered() {
        let model = makeModel(isCaptured: true)
        XCTAssertEqual(model.cover(scenePhase: .active, isUnlocked: true), .captured)
    }

    func testCaptureCoverFollowsScreenState() {
        let model = makeModel()
        screen.isCaptured = true
        model.refreshCaptureState()
        XCTAssertEqual(model.cover(scenePhase: .active, isUnlocked: true), .captured)
        screen.isCaptured = false
        model.refreshCaptureState()
        XCTAssertNil(model.cover(scenePhase: .active, isUnlocked: true))
    }

    func testCaptureDoesNotCoverLockGate() {
        let model = makeModel(isCaptured: true)
        XCTAssertNil(model.cover(scenePhase: .active, isUnlocked: false))
    }

    func testScreenshotCoversUntilAcknowledged() {
        let model = makeModel()
        model.screenshotTaken(isUnlocked: true)
        XCTAssertTrue(model.hasPendingScreenshot)
        XCTAssertEqual(model.cover(scenePhase: .active, isUnlocked: true), .screenshot)
        model.acknowledgeScreenshot()
        XCTAssertFalse(model.hasPendingScreenshot)
        XCTAssertNil(model.cover(scenePhase: .active, isUnlocked: true))
    }

    func testScreenshotOfLockGateIsIgnored() {
        let model = makeModel()
        model.screenshotTaken(isUnlocked: false)
        XCTAssertFalse(model.hasPendingScreenshot)
    }

    func testScreenshotOfCaptureCoverIsIgnored() {
        let model = makeModel(isCaptured: true)
        model.screenshotTaken(isUnlocked: true)
        XCTAssertFalse(model.hasPendingScreenshot)
    }

    func testCaptureCoverTakesPriorityAndKeepsPendingScreenshot() {
        let model = makeModel()
        model.screenshotTaken(isUnlocked: true)
        screen.isCaptured = true
        model.refreshCaptureState()
        XCTAssertEqual(model.cover(scenePhase: .active, isUnlocked: true), .captured)
        screen.isCaptured = false
        model.refreshCaptureState()
        XCTAssertEqual(model.cover(scenePhase: .active, isUnlocked: true), .screenshot)
    }

    func testPendingScreenshotSurvivesLockAndUnlock() {
        let model = makeModel()
        model.screenshotTaken(isUnlocked: true)
        XCTAssertNil(model.cover(scenePhase: .active, isUnlocked: false))
        XCTAssertEqual(model.cover(scenePhase: .active, isUnlocked: true), .screenshot)
    }
}
