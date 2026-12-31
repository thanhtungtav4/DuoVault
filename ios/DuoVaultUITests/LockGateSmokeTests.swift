import XCTest

final class LockGateSmokeTests: XCTestCase {
    @MainActor
    func testReferenceLockGate() throws {
        let app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(vi)", "-AppleLocale", "vi_VN"]
        app.launch()
        XCTAssertTrue(app.staticTexts["Két đang khóa"].waitForExistence(timeout: 5))
        XCTAssertFalse(app.buttons["Spaces"].exists)
        let primary = app.buttons["Mở két (demo)"]
        XCTAssertTrue(primary.isHittable)
        for label in ["Dữ liệu mẫu · Bắt đầu", "Két thử có mã hóa", "Thử đăng nhập OTP dev"] {
            let secondary = app.buttons[label]
            XCTAssertTrue(secondary.isHittable, label)
            XCTAssertLessThanOrEqual(secondary.frame.maxY, primary.frame.minY, label)
        }
        XCTAssertGreaterThan(primary.frame.maxY, app.frame.height * 0.85)
        try app.performAccessibilityAudit(for: [.hitRegion, .sufficientElementDescription, .textClipped, .trait])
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
