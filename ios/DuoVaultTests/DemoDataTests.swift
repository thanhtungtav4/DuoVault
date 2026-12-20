import XCTest
@testable import DuoVault

/// Khóa số liệu mẫu của DemoData: hai nền (iOS/Android) phải giữ cùng một bộ số,
/// đổi số ở đây thì phải đổi cả bên Android và ngược lại.
final class DemoDataTests: XCTestCase {
    func testQuotaNumbersAreLocked() {
        // Quota phạm vi Space sở hữu: tổng 5 GiB, đã dùng 2 GiB gồm cả thành viên.
        XCTAssertEqual(DemoData.ownedSpaceTotalBytes, 5_368_709_120)
        XCTAssertEqual(DemoData.ownedSpaceOwnerUsedBytes, 1_073_741_824)
        XCTAssertEqual(DemoData.ownedSpaceMembersUsedBytes, 1_073_741_824)
        XCTAssertEqual(DemoData.ownedSpaceUsedBytes, 2_147_483_648)
        XCTAssertEqual(
            DemoData.ownedSpaceOwnerUsedBytes + DemoData.ownedSpaceMembersUsedBytes,
            DemoData.ownedSpaceUsedBytes
        )
        // Phần của chủ khớp dung lượng của bạn ở chi tiết Space sở hữu;
        // phần của thành viên còn lại không vượt trần thành viên không phải chủ.
        XCTAssertEqual(
            DemoData.ownedSpaceOwnerUsedBytes,
            DemoData.openableSpace.yourStorageUsedBytes
        )
        XCTAssertLessThanOrEqual(
            DemoData.ownedSpaceMembersUsedBytes, DemoData.nonOwnerMemberCapBytes
        )
        XCTAssertEqual(DemoData.nonOwnerMemberCapBytes, 1_342_177_280)
        XCTAssertEqual(DemoData.ownedSpaceRemainingBytes, 3_221_225_472)
        XCTAssertEqual(DemoData.ownedSpaceUsedPercent, 40)
        XCTAssertEqual(DemoData.ownedSpaceCount, 1)
        XCTAssertEqual(DemoData.ownedSpaceLimit, 1)
        // Lời mời chưa chấp nhận không tính suất tham gia: chỉ 2 Space đã là thành viên.
        XCTAssertEqual(DemoData.joinedSpaceCount, 2)
        XCTAssertEqual(DemoData.joinedSpaceLimit, 3)
    }

    func testVaultTilesAreLocked() {
        XCTAssertEqual(DemoData.vaultTiles.count, 6)
        XCTAssertEqual(DemoData.vaultTiles.map(\.id), [1, 2, 3, 4, 5, 6])
        XCTAssertEqual(
            DemoData.vaultTiles.map(\.kind),
            [.photo, .video, .document, .photo, .photo, .video]
        )
    }

    func testSpacesAreLocked() {
        XCTAssertEqual(DemoData.spaces.count, 4)
        XCTAssertEqual(DemoData.spaces.map(\.id), [1, 2, 3, 4])
        XCTAssertEqual(
            DemoData.spaces.map(\.role),
            [.owner, .member, .member, .invitee]
        )
        XCTAssertEqual(
            DemoData.spaces.map(\.status),
            [.active, .active, .paused, .invitePending]
        )
        XCTAssertEqual(DemoData.spaces.map(\.memberCount), [2, 2, 4, 2])
        XCTAssertEqual(
            DemoData.spaces.map(\.yourStorageUsedBytes),
            [1_073_741_824, 536_870_912, 268_435_456, 0]
        )
    }

    func testExactlyOneSpaceIsOpenable() {
        let openable = DemoData.spaces.filter(\.isOpenable)
        XCTAssertEqual(openable.count, 1)
        XCTAssertEqual(DemoData.openableSpace.id, 1)
        XCTAssertTrue(DemoData.openableSpace.isOpenable)
        XCTAssertFalse(DemoData.spaces[1].isOpenable)
        XCTAssertFalse(DemoData.spaces[2].isOpenable)
        XCTAssertFalse(DemoData.spaces[3].isOpenable)
    }
}
