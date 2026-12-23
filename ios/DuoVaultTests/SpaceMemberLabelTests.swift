import Foundation
import XCTest
@testable import DuoVault

final class SpaceMemberLabelTests: XCTestCase {
    func testEnglishZeroOneAndTwoUseTheBundledPluralForms() throws {
        let bundle = try localizedBundle("en")
        XCTAssertEqual(SpaceMemberLabel.text(for: 0, bundle: bundle), "0 members")
        XCTAssertEqual(SpaceMemberLabel.text(for: 1, bundle: bundle), "1 member")
        XCTAssertEqual(SpaceMemberLabel.text(for: 2, bundle: bundle), "2 members")
    }

    func testVietnameseZeroOneAndTwoKeepTheSameForm() throws {
        let bundle = try localizedBundle("vi")
        for count in 0...2 {
            XCTAssertEqual(SpaceMemberLabel.text(for: count, bundle: bundle), "\(count) thành viên")
        }
    }

    private func localizedBundle(_ language: String) throws -> Bundle {
        let url = try XCTUnwrap(Bundle.main.url(forResource: language, withExtension: "lproj"))
        return try XCTUnwrap(Bundle(url: url))
    }
}
