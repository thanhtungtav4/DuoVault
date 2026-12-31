import XCTest
@testable import DuoVault

final class JourneyTests: XCTestCase {
    func testExpiryAndRevocationInvalidateOldChoices() throws {
        var state = Journey()
        func walk(_ sequence: String) throws {
            for target in sequence.split(separator: " ") {
                state.select(try XCTUnwrap(state.choices.first { $0.target == target }))
            }
        }
        try walk("unlock vault spaces cloud mode policy review room invite link receive compare approve confirm member")
        let viewer = try XCTUnwrap(state.choices.first { $0.target == "memberView" })
        try walk("timedOut")
        state.select(viewer)
        state.back()
        XCTAssertEqual(state.route, "timedOut")
        try walk("renew member memberView revoked room")
        XCTAssertFalse(state.flags.contains("joined"))
        XCTAssertFalse(state.choices.contains { $0.target == "member" })
        XCTAssertTrue(state.choices.contains { $0.target == "invite" })
    }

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
                XCTAssertFalse(state.choices.isEmpty)
                XCTAssertFalse(state.paragraphs.isEmpty)
                XCTAssertFalse(state.paragraphs.contains { $0.hasPrefix("?") })
                if !action.changes.isEmpty { XCTAssertFalse(state.canReturn) }
            }
        }
    }
}
