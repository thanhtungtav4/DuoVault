/// Dữ liệu giả cố định cho khung demo. Không lưu bền, không mã hóa, không máy chủ.
/// Chuỗi hiển thị nằm ở Localizable.xcstrings; ở đây chỉ giữ khóa chuỗi và số liệu mẫu.
enum DemoData {
    // MARK: - Gói & dung lượng (chính sách CTO 20/12/2026)
    // Quota chỉ tính cho Space sở hữu và gồm cả dung lượng thành viên đóng góp
    // vào Space đó; dung lượng đóng góp ở Space tham gia không tính vào đây.

    /// Tổng quota của Space sở hữu (mẫu): 5 GiB.
    static let ownedSpaceTotalBytes: Int64 = 5_368_709_120
    /// Phần đã dùng mẫu của chính chủ sở hữu trong Space sở hữu: 1 GiB.
    static let ownedSpaceOwnerUsedBytes: Int64 = 1_073_741_824
    /// Phần đã dùng mẫu của thành viên còn lại trong Space sở hữu: 1 GiB,
    /// dưới trần 1,25 GiB cho thành viên không phải chủ.
    static let ownedSpaceMembersUsedBytes: Int64 = 1_073_741_824
    /// Trần dung lượng mỗi thành viên không phải chủ: 1,25 GiB (25% quota Space).
    static let nonOwnerMemberCapBytes: Int64 = 1_342_177_280
    static let ownedSpaceLimit = 1
    static let joinedSpaceLimit = 3

    /// Tổng đã dùng mẫu của Space sở hữu: chủ 1 GiB + thành viên 1 GiB = 2 GiB.
    static var ownedSpaceUsedBytes: Int64 {
        ownedSpaceOwnerUsedBytes + ownedSpaceMembersUsedBytes
    }

    static var ownedSpaceRemainingBytes: Int64 {
        ownedSpaceTotalBytes - ownedSpaceUsedBytes
    }

    /// Phần trăm đã dùng của Space sở hữu, làm tròn xuống để không phóng đại.
    static var ownedSpaceUsedPercent: Int64 {
        ownedSpaceTotalBytes > 0 ? ownedSpaceUsedBytes * 100 / ownedSpaceTotalBytes : 0
    }

    /// Số Space sở hữu mẫu, đếm từ danh sách Space bên dưới.
    static var ownedSpaceCount: Int {
        spaces.count { $0.role == .owner }
    }

    /// Số suất Space tham gia mẫu, đếm từ danh sách Space bên dưới: chỉ tính
    /// khi đã là thành viên (kể cả Space đang tạm dừng). Lời mời chưa chấp
    /// nhận (vai trò người được mời) không tính suất; suất chỉ tính từ khi
    /// chấp nhận/tiêu hao lời mời theo CTO-SLOT-01.
    static var joinedSpaceCount: Int {
        spaces.count { $0.role == .member }
    }

    // MARK: - Két

    enum TileKind {
        case photo
        case document
        case video

        var titleKey: String {
            switch self {
            case .photo: return "vault.tile.photo"
            case .document: return "vault.tile.document"
            case .video: return "vault.tile.video"
            }
        }
    }

    struct VaultTile: Identifiable {
        let id: Int
        let kind: TileKind
        /// Màu ô giả; loại mục luôn có nhãn chữ đi kèm, không chỉ dựa vào màu.
        let colorHex: UInt32
    }

    static let vaultTiles: [VaultTile] = [
        VaultTile(id: 1, kind: .photo, colorHex: 0x2E5E4E),
        VaultTile(id: 2, kind: .video, colorHex: 0x4A3A5E),
        VaultTile(id: 3, kind: .document, colorHex: 0x5E4A2E),
        VaultTile(id: 4, kind: .photo, colorHex: 0x2E4A5E),
        VaultTile(id: 5, kind: .photo, colorHex: 0x5E2E3A),
        VaultTile(id: 6, kind: .video, colorHex: 0x3A5E2E),
    ]

    // MARK: - Space

    enum SpaceRole {
        case owner
        case member
        /// Có lời mời nhưng chưa chấp nhận/tiêu hao: chưa là thành viên, chưa tính suất.
        case invitee

        var titleKey: String {
            switch self {
            case .owner: return "space.role.owner"
            case .member: return "space.role.member"
            case .invitee: return "space.role.invitee"
            }
        }
    }

    enum SpaceStatus {
        case active
        case paused
        case invitePending

        var titleKey: String {
            switch self {
            case .active: return "space.status.active"
            case .paused: return "space.status.paused"
            case .invitePending: return "space.status.invitePending"
            }
        }
    }

    struct DemoSpace: Identifiable {
        let id: Int
        let nameKey: String
        let role: SpaceRole
        let status: SpaceStatus
        let memberCount: Int
        /// Dung lượng mẫu của chính người dùng đóng góp trong Space này.
        /// Chỉ phần ở Space sở hữu mới nằm trong quota ở trên; phần ở Space
        /// tham gia tính vào quota của Space đó, không tính vào quota của bạn.
        let yourStorageUsedBytes: Int64

        /// Chỉ thẻ đang hoạt động của chủ sở hữu mới bấm vào chi tiết được.
        var isOpenable: Bool { role == .owner && status == .active }
    }

    static let spaces: [DemoSpace] = [
        DemoSpace(
            id: 1, nameKey: "space.demo.family", role: .owner, status: .active,
            memberCount: 2, yourStorageUsedBytes: ownedSpaceOwnerUsedBytes
        ),
        DemoSpace(
            id: 2, nameKey: "space.demo.partner", role: .member, status: .active,
            memberCount: 2, yourStorageUsedBytes: 536_870_912
        ),
        DemoSpace(
            id: 3, nameKey: "space.demo.group", role: .member, status: .paused,
            memberCount: 4, yourStorageUsedBytes: 268_435_456
        ),
        DemoSpace(
            id: 4, nameKey: "space.demo.invite", role: .invitee, status: .invitePending,
            memberCount: 2, yourStorageUsedBytes: 0
        ),
    ]

    /// Space duy nhất mở được chi tiết trong bản demo.
    static var openableSpace: DemoSpace {
        // Fixture cố định ở trên luôn có đúng một thẻ mở được.
        spaces.first(where: \.isOpenable) ?? spaces[0]
    }
}
