import XCTest
@testable import DuoVault

/// Khóa cách định dạng byte theo locale của app: vi dùng "." nhóm nghìn và "," thập phân,
/// en dùng ngược lại. Cùng kỳ vọng với bản Android.
final class ByteFormattingTests: XCTestCase {
    private let vietnamese = Locale(identifier: "vi")
    private let english = Locale(identifier: "en")

    func testGibibytesNumberVietnamese() {
        XCTAssertEqual(
            ByteFormatting.gibibytesNumber(DemoData.ownedSpaceTotalBytes, locale: vietnamese), "5"
        )
        XCTAssertEqual(
            ByteFormatting.gibibytesNumber(DemoData.ownedSpaceUsedBytes, locale: vietnamese), "2"
        )
        XCTAssertEqual(
            ByteFormatting.gibibytesNumber(DemoData.ownedSpaceRemainingBytes, locale: vietnamese), "3"
        )
        XCTAssertEqual(
            ByteFormatting.gibibytesNumber(DemoData.nonOwnerMemberCapBytes, locale: vietnamese), "1,25"
        )
        XCTAssertEqual(
            ByteFormatting.gibibytesNumber(805_306_368, locale: vietnamese), "0,75"
        )
        XCTAssertEqual(ByteFormatting.gibibytesNumber(0, locale: vietnamese), "0")
    }

    func testGibibytesNumberEnglish() {
        XCTAssertEqual(
            ByteFormatting.gibibytesNumber(DemoData.ownedSpaceTotalBytes, locale: english), "5"
        )
        XCTAssertEqual(
            ByteFormatting.gibibytesNumber(DemoData.ownedSpaceUsedBytes, locale: english), "2"
        )
        XCTAssertEqual(
            ByteFormatting.gibibytesNumber(DemoData.ownedSpaceRemainingBytes, locale: english), "3"
        )
        XCTAssertEqual(
            ByteFormatting.gibibytesNumber(DemoData.nonOwnerMemberCapBytes, locale: english), "1.25"
        )
        XCTAssertEqual(
            ByteFormatting.gibibytesNumber(805_306_368, locale: english), "0.75"
        )
        XCTAssertEqual(ByteFormatting.gibibytesNumber(0, locale: english), "0")
    }

    func testGroupedVietnamese() {
        XCTAssertEqual(
            ByteFormatting.grouped(DemoData.ownedSpaceTotalBytes, locale: vietnamese), "5.368.709.120"
        )
        XCTAssertEqual(
            ByteFormatting.grouped(DemoData.ownedSpaceUsedBytes, locale: vietnamese), "2.147.483.648"
        )
        XCTAssertEqual(
            ByteFormatting.grouped(DemoData.nonOwnerMemberCapBytes, locale: vietnamese), "1.342.177.280"
        )
        XCTAssertEqual(ByteFormatting.grouped(0, locale: vietnamese), "0")
    }

    func testGroupedEnglish() {
        XCTAssertEqual(
            ByteFormatting.grouped(DemoData.ownedSpaceTotalBytes, locale: english), "5,368,709,120"
        )
        XCTAssertEqual(
            ByteFormatting.grouped(DemoData.ownedSpaceUsedBytes, locale: english), "2,147,483,648"
        )
        XCTAssertEqual(
            ByteFormatting.grouped(DemoData.nonOwnerMemberCapBytes, locale: english), "1,342,177,280"
        )
        XCTAssertEqual(ByteFormatting.grouped(0, locale: english), "0")
    }
}
