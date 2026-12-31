import XCTest
@testable import DuoVault

final class JourneyTests: XCTestCase {
    func testScenarios() throws {
        let initial = Journey()
        XCTAssertNotNil(initial.page)
        for page in initial.pages.values {
            for action in page.choices {
                XCTAssertNotNil(initial.pages[action.target], action.label)
            }
        }
        for line in Journey.source.split(separator: "\n") where line.hasPrefix("# ") {
            var state = initial
            for target in line.split(separator: " ").dropFirst(2) {
                let action = try XCTUnwrap(state.choices.first { $0.target == target }, "\(state.route) → \(target)")
                state.select(action)
                XCTAssertEqual(state.route, String(target))
                if !action.changes.isEmpty { XCTAssertFalse(state.canReturn) }
            }
        }
    }
}
