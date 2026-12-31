import XCTest

final class JourneySmokeTests: XCTestCase {
    @MainActor
    func testPreviewStatesAtLargeTextSize() {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-UIPreferredContentSizeCategoryName", "UICTContentSizeCategoryAccessibilityXXXL"]
        app.launch()
        let entry = app.buttons["Dữ liệu mẫu · Bắt đầu"]
        XCTAssertTrue(entry.waitForExistence(timeout: 5))
        if !entry.isHittable { app.swipeUp() }
        entry.tap()
        for message in ["Chưa có nội dung", "Đang tải…", "Không thể tải dữ liệu"] {
            app.buttons["Dữ liệu mẫu"].tap()
            XCTAssertTrue(app.staticTexts[message].exists)
            XCTAssertFalse(app.buttons["go.email"].exists)
        }
        app.buttons["Thử lại"].tap()
        XCTAssertTrue(app.buttons["go.email"].exists)
        app.buttons["Khóa"].tap()
        XCTAssertTrue(entry.exists)
    }

    @MainActor
    func testReviewScreens() {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launch()
        let targets: Set<String> = ["start", "otp", "key", "unlock", "vault", "photo",
                                    "spaces", "room", "mode", "invite", "settings", "quota"]
        var captured = Set<String>()
        let paths = [
            "email otp password key bio backup vault settings quota",
            "unlock vault pick importPhoto original vault photo vault spaces cloud mode policy review room invite",
        ]
        for path in paths {
            for route in ["start"] + path.split(separator: " ").map(String.init) {
                let id = route == "start" ? "Dữ liệu mẫu · Bắt đầu" : "go." + route
                let button = app.buttons[id].firstMatch
                XCTAssertTrue(button.waitForExistence(timeout: 5), id)
                for _ in 0..<5 where !button.isHittable { app.swipeUp() }
                button.tap()
                let next = app.buttons["mode.continue"]
                if ["policy", "onlinePolicy", "free"].contains(route), next.exists {
                    if !next.isHittable { app.swipeUp() }
                    next.tap()
                }
                XCTAssertTrue(app.staticTexts["demo." + route].exists, route)
                if targets.contains(route), captured.insert(route).inserted {
                    let shot = XCTAttachment(screenshot: app.screenshot())
                    shot.name = "ios-" + route
                    shot.lifetime = .keepAlways
                    add(shot)
                }
            }
            app.buttons["Khóa"].tap()
        }
        XCTAssertEqual(captured, targets)
    }

    @MainActor
    func testNativeScenarios() throws {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launch()
        var captured = Set<String>()
        let readOnly: Set<String> = ["guestPhoto", "guestVideo", "auxPhoto", "auxVideo"]
        let owner: Set<String> = ["photo", "video", "playing", "spacePhoto", "spaceVideo"]
        var viewersChecked = Set<String>()
        let url = try XCTUnwrap(Bundle(for: Self.self).url(forResource: "JourneySmoke", withExtension: "txt"))
        let paths = try String(contentsOf: url, encoding: .utf8)
        for path in paths.split(separator: "\n") {
            for route in ["start"] + path.split(separator: " ").map(String.init) {
                let entry = route == "start" && app.buttons["Dữ liệu mẫu · Bắt đầu"].exists
                let button = app.buttons[entry ? "Dữ liệu mẫu · Bắt đầu" : "go." + route].firstMatch
                XCTAssertTrue(button.exists || button.waitForExistence(timeout: 5), route)
                for _ in 0..<5 where !button.isHittable { app.swipeUp() }
                button.tap()
                let next = app.buttons["mode.continue"]
                if ["policy", "onlinePolicy", "free"].contains(route), next.exists {
                    if !next.isHittable { app.swipeUp() }
                    next.tap()
                }
                let title = app.staticTexts["demo." + route]
                XCTAssertTrue(title.exists || title.waitForExistence(timeout: 4), route)
                XCTAssertTrue(app.buttons["Dữ liệu mẫu"].exists)
                if (readOnly.contains(route) || owner.contains(route)), viewersChecked.insert(route).inserted {
                    for label in ["Vào Space", "Xuất", "Xóa"] {
                        XCTAssertEqual(app.buttons[label].exists, owner.contains(route), "\(route) · \(label)")
                    }
                    XCTAssertTrue(app.buttons["Thông tin"].exists, route)
                    if readOnly.contains(route) { XCTAssertTrue(app.buttons["Đóng"].exists, route) }
                }
                if captured.insert(route).inserted {
                    let shot = XCTAttachment(screenshot: app.screenshot())
                    shot.name = "ios-" + route
                    shot.lifetime = .keepAlways
                    add(shot)
                }
            }
            app.buttons["Khóa"].tap()
        }
        XCTAssertEqual(viewersChecked, readOnly.union(owner))
    }
}
