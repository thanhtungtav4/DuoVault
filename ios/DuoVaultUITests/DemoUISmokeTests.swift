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

    /// Keychain, đĩa và lõi Rust thật: thêm ảnh giả, tắt hẳn app, mở lại, xem ảnh.
    @MainActor
    func testEncryptedPhotoIsStillThereAfterRelaunch() {
        continueAfterFailure = false
        let password = "fake-pass-1"
        let app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(en)", "-AppleLocale", "en_US"]
        app.launchEnvironment["DUETVAULT_UI_VAULT_FIXTURE"] = UUID().uuidString
        app.launch()
        tapButton("Encrypted test vault", in: app)
        type(password, into: "devvault.password", in: app)
        type(password, into: "devvault.confirm", in: app)
        let shown = app.staticTexts["devvault.password.shown"]
        XCTAssertFalse(shown.exists)
        app.buttons["devvault.password.toggle"].tap()
        XCTAssertTrue(shown.waitForExistence(timeout: 5))
        XCTAssertEqual(shown.label, password)
        XCTAssertFalse(app.staticTexts["devvault.confirm.shown"].exists)
        app.buttons["devvault.password.toggle"].tap()
        XCTAssertTrue(shown.waitForNonExistence(timeout: 5))
        attachScreen(app, named: "duetvault-ios-devvault-create")
        tapButton("Create vault", in: app)
        XCTAssertTrue(app.staticTexts["devvault.recovery.key"].waitForExistence(timeout: 20))
        // Không chụp màn hình này: ảnh lên artifact CI, và khóa khôi phục không được lên đó dù là giả.
        tapButton("I have written it down", in: app)
        for count in 1...4 {
            tapButton("Add a fake photo", in: app)
            let added = app.buttons.matching(identifier: "devvault.photo").element(boundBy: count - 1)
            XCTAssertTrue(added.waitForExistence(timeout: 20))
        }
        attachScreen(app, named: "duetvault-ios-devvault-grid")

        app.terminate()
        app.launch()
        tapButton("Encrypted test vault", in: app)
        type(password, into: "devvault.password", in: app)
        attachScreen(app, named: "duetvault-ios-devvault-unlock")
        tapButton("Unlock", in: app)
        let photo = app.buttons.matching(identifier: "devvault.photo").firstMatch
        XCTAssertTrue(photo.waitForExistence(timeout: 20))
        photo.tap()
        XCTAssertTrue(app.images["devvault.viewer.image"].waitForExistence(timeout: 20))
        attachScreen(app, named: "duetvault-ios-devvault-viewer")
        app.buttons["devvault.viewer.back"].tap()

        XCUIDevice.shared.press(.home)
        app.activate()
        assertText("Your vault is locked", in: app)
    }

    @MainActor
    private func type(_ text: String, into identifier: String, in app: XCUIApplication) {
        let field = app.secureTextFields[identifier]
        XCTAssertTrue(field.waitForExistence(timeout: 10), "Missing field: \(identifier)")
        field.tap()
        field.typeText(text)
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
