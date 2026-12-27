import XCTest
@testable import S8Probe

final class ProbeTests: XCTestCase {
    func testNativeVersionAndLock() throws {
        XCTAssertEqual(coreVersion(), "@EXPECTED@")
        XCTAssertEqual(formatVersion(), 0)
        let session = CoreSession()
        XCTAssertEqual(session.lockState(), .locked)
        try session.lock()
        try session.lock()
        XCTAssertEqual(session.lockState(), .locked)
        XCTAssertThrowsError(try session.requireUnlocked()) {
            XCTAssertEqual($0 as? CoreError, .VaultLocked)
        }
    }

    func testNativeInvalidInput() throws {
        XCTAssertNoThrow(try validateInputLen(len: 1_048_576))
        XCTAssertThrowsError(try validateInputLen(len: 1_048_577)) {
            XCTAssertEqual($0 as? CoreError, .InputTooLarge)
        }
        XCTAssertThrowsError(try ensureFormatVersionSupported(version: 0)) {
            XCTAssertEqual($0 as? CoreError, .UnsupportedFormatVersion)
        }
    }
}
