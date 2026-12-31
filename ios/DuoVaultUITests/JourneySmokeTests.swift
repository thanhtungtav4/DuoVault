import XCTest

final class JourneySmokeTests: XCTestCase {
    @MainActor
    func testNativeScenarios() throws {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launch()
        var captured = Set<String>()
        let url = try XCTUnwrap(Bundle(for: Self.self).url(forResource: "JourneySmoke", withExtension: "txt"))
        let paths = try String(contentsOf: url, encoding: .utf8)
        for path in paths.split(separator: "\n") {
            for route in ["start"] + path.split(separator: " ").map(String.init) {
                let entry = route == "start" && app.buttons["Dữ liệu mẫu · Bắt đầu"].exists
                let button = app.buttons[entry ? "Dữ liệu mẫu · Bắt đầu" : "go." + route].firstMatch
                XCTAssertTrue(button.exists || button.waitForExistence(timeout: 5), route)
                if !button.isHittable { app.swipeUp() }
                button.tap()
                let title = app.staticTexts["demo." + route]
                XCTAssertTrue(title.exists || title.waitForExistence(timeout: 4), route)
                XCTAssertTrue(app.buttons["Dữ liệu mẫu"].exists)
                if captured.insert(route).inserted {
                    let shot = XCTAttachment(screenshot: app.screenshot())
                    shot.name = "ios-" + route
                    shot.lifetime = .keepAlways
                    add(shot)
                }
            }
            app.buttons["Khóa"].tap()
        }
    }
}
