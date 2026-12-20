import XCTest
@testable import DuoVault

/// Version hiển thị lấy từ bundle; thiếu/rỗng thì chưa rõ, không bịa số.
final class AppVersionTests: XCTestCase {
    func testResolveKeepsBundleVersion() {
        XCTAssertEqual(AppVersion.resolve("0.1.0"), "0.1.0")
        XCTAssertEqual(AppVersion.resolve("  0.1.0  "), "0.1.0")
    }

    func testResolveTreatsMissingVersionAsUnknown() {
        XCTAssertNil(AppVersion.resolve(nil))
        XCTAssertNil(AppVersion.resolve(""))
        XCTAssertNil(AppVersion.resolve("   "))
    }
}
