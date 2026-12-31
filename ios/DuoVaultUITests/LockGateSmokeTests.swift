import XCTest

final class LockGateSmokeTests: XCTestCase {
    @MainActor
    func testReferenceLockGate() {
        let app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(vi)", "-AppleLocale", "vi_VN"]
        app.launch()
        XCTAssertTrue(app.staticTexts["Két đang khóa"].waitForExistence(timeout: 5))
        XCTAssertFalse(app.buttons["Spaces"].exists)
        let shot = XCTAttachment(screenshot: app.screenshot())
        shot.name = "ios-lock-gate"
        shot.lifetime = .keepAlways
        add(shot)
    }

    @MainActor
    func testLockGateActionsReachableAtLargestText() {
        let app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(en)", "-AppleLocale", "en_US",
                               "-UIPreferredContentSizeCategoryName", "UICTContentSizeCategoryAccessibilityXXXL"]
        app.launch()
        XCTAssertTrue(app.staticTexts["Your vault is locked"].waitForExistence(timeout: 5))
        let labels = ["Dữ liệu mẫu · Bắt đầu", "Encrypted test vault", "Try dev OTP sign-in", "Open vault (demo)"]
        for label in labels {
            let button = app.buttons[label]
            XCTAssertTrue(button.waitForExistence(timeout: 5), label)
            for _ in 0..<5 where !button.isHittable { app.swipeUp() }
            for _ in 0..<5 where !button.isHittable { app.swipeDown() }
            XCTAssertTrue(button.isHittable, label)
            XCTAssertGreaterThanOrEqual(button.frame.height, 44, label)
        }
    }
}
