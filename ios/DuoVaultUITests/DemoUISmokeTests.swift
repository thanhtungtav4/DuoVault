import XCTest

final class DemoUISmokeTests: XCTestCase {
    @MainActor
    func testLockSpaceDetailsBackQuotaAndLockAgain() {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(en)", "-AppleLocale", "en_US"]
        app.launch()

        assertText("Your vault is locked", in: app)
        tapButton("Open vault (demo)", in: app)
        assertText("Your vault", in: app)
        tapButton("Spaces", in: app)
        tapButton("Sample family", in: app)
        assertText("Space details", in: app)
        assertText("2 members", in: app, containing: true)
        attachScreen(app, named: "duetvault-ios-space-detail")
        tapButton("Back", in: app)
        assertText("Sample family", in: app, containing: true)
        tapButton("Settings", in: app)
        tapButton("Plan & owned-space storage (demo)", in: app)
        assertText("Plan & storage", in: app)
        attachScreen(app, named: "duetvault-ios-quota")
        tapButton("Lock the vault and return to the lock gate", in: app)
        assertText("Your vault is locked", in: app)
    }

    #if targetEnvironment(simulator)
    @MainActor
    func testDevOtpScreenDoesNotOpenVault() {
        let app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(en)", "-AppleLocale", "en_US"]
        app.launch()
        tapButton("Try dev OTP sign-in", in: app)
        assertText("Dev OTP sign-in", in: app)
        XCTAssertFalse(app.buttons["Open vault (demo)"].exists)
        XCTAssertFalse(app.buttons["Spaces"].exists)
        tapButton("Close and forget local session", in: app)
        assertText("Your vault is locked", in: app)
    }
    #endif

    @MainActor
    private func attachScreen(_ app: XCUIApplication, named name: String) {
        let screenshot = XCTAttachment(screenshot: app.screenshot())
        screenshot.name = name
        screenshot.lifetime = .keepAlways
        add(screenshot)
    }

    @MainActor
    private func assertText(_ label: String, in app: XCUIApplication, containing: Bool = false) {
        let match = containing
            ? app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS %@", label)).firstMatch
            : app.staticTexts[label].firstMatch
        XCTAssertTrue(match.waitForExistence(timeout: 5), "Missing text: \(label)")
    }

    @MainActor
    private func tapButton(_ label: String, in app: XCUIApplication) {
        let button = app.buttons.matching(NSPredicate(format: "label CONTAINS %@", label)).firstMatch
        XCTAssertTrue(button.waitForExistence(timeout: 5), "Missing button: \(label)")
        button.tap()
    }
}
