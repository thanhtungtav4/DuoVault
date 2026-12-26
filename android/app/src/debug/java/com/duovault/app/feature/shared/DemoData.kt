package com.duovault.app.feature.shared

import com.duovault.app.R

/**
 * Dữ liệu giả cố định cho khung demo. Không lưu bền, không mã hóa, không máy chủ.
 * Chuỗi hiển thị nằm ở res/values(-en)/strings.xml; ở đây chỉ giữ id chuỗi và số liệu mẫu.
 */
object DemoData {
    // Gói & dung lượng (chính sách CTO 20/12/2026).
    // Quota chỉ tính cho Space sở hữu và gồm cả dung lượng thành viên đóng góp
    // vào Space đó; dung lượng đóng góp ở Space tham gia không tính vào đây.

    /** Tổng quota của Space sở hữu (mẫu): 5 GiB. */
    const val OWNED_SPACE_TOTAL_BYTES: Long = 5_368_709_120L

    /** Phần đã dùng mẫu của chính chủ sở hữu trong Space sở hữu: 1 GiB. */
    const val OWNED_SPACE_OWNER_USED_BYTES: Long = 1_073_741_824L

    /**
     * Phần đã dùng mẫu của thành viên còn lại trong Space sở hữu: 1 GiB,
     * dưới trần 1,25 GiB cho thành viên không phải chủ.
     */
    const val OWNED_SPACE_MEMBERS_USED_BYTES: Long = 1_073_741_824L

    /** Trần dung lượng mỗi thành viên không phải chủ: 1,25 GiB (25% quota Space). */
    const val NON_OWNER_MEMBER_CAP_BYTES: Long = 1_342_177_280L
    const val OWNED_SPACE_LIMIT: Int = 1
    const val JOINED_SPACE_LIMIT: Int = 3

    /** Tổng đã dùng mẫu của Space sở hữu: chủ 1 GiB + thành viên 1 GiB = 2 GiB. */
    val ownedSpaceUsedBytes: Long
        get() = OWNED_SPACE_OWNER_USED_BYTES + OWNED_SPACE_MEMBERS_USED_BYTES

    val ownedSpaceRemainingBytes: Long
        get() = OWNED_SPACE_TOTAL_BYTES - ownedSpaceUsedBytes

    /** Phần trăm đã dùng của Space sở hữu, làm tròn xuống để không phóng đại. */
    val ownedSpaceUsedPercent: Long
        get() = if (OWNED_SPACE_TOTAL_BYTES > 0) {
            ownedSpaceUsedBytes * 100 / OWNED_SPACE_TOTAL_BYTES
        } else {
            0L
        }

    /** Số Space sở hữu mẫu, đếm từ danh sách Space bên dưới. */
    val ownedSpaceCount: Int
        get() = spaces.count { it.role == SpaceRole.OWNER }

    /**
     * Số suất Space tham gia mẫu, đếm từ danh sách Space bên dưới: chỉ tính
     * khi đã là thành viên (kể cả Space đang tạm dừng). Lời mời chưa chấp
     * nhận (vai trò người được mời) không tính suất; suất chỉ tính từ khi
     * chấp nhận/tiêu hao lời mời theo CTO-SLOT-01.
     */
    val joinedSpaceCount: Int
        get() = spaces.count { it.role == SpaceRole.MEMBER }

    // Két

    enum class TileKind(val titleRes: Int) {
        PHOTO(R.string.vault_tile_photo),
        DOCUMENT(R.string.vault_tile_document),
        VIDEO(R.string.vault_tile_video),
    }

    data class VaultTile(
        val id: Int,
        val kind: TileKind,
        /** Màu ô giả; loại mục luôn có nhãn chữ đi kèm, không chỉ dựa vào màu. */
        val colorHex: Long,
    )

    val vaultTiles: List<VaultTile> = listOf(
        VaultTile(id = 1, kind = TileKind.PHOTO, colorHex = 0xFF2E5E4E),
        VaultTile(id = 2, kind = TileKind.VIDEO, colorHex = 0xFF4A3A5E),
        VaultTile(id = 3, kind = TileKind.DOCUMENT, colorHex = 0xFF5E4A2E),
        VaultTile(id = 4, kind = TileKind.PHOTO, colorHex = 0xFF2E4A5E),
        VaultTile(id = 5, kind = TileKind.PHOTO, colorHex = 0xFF5E2E3A),
        VaultTile(id = 6, kind = TileKind.VIDEO, colorHex = 0xFF3A5E2E),
    )

    // Space

    enum class SpaceRole(val titleRes: Int) {
        OWNER(R.string.space_role_owner),
        MEMBER(R.string.space_role_member),

        /** Có lời mời nhưng chưa chấp nhận/tiêu hao: chưa là thành viên, chưa tính suất. */
        INVITEE(R.string.space_role_invitee),
    }

    enum class SpaceStatus(val titleRes: Int) {
        ACTIVE(R.string.space_status_active),
        PAUSED(R.string.space_status_paused),
        INVITE_PENDING(R.string.space_status_invite_pending),
    }

    data class DemoSpace(
        val id: Int,
        val nameRes: Int,
        val role: SpaceRole,
        val status: SpaceStatus,
        val memberCount: Int,
        /**
         * Dung lượng mẫu của chính người dùng đóng góp trong Space này.
         * Chỉ phần ở Space sở hữu mới nằm trong quota ở trên; phần ở Space
         * tham gia tính vào quota của Space đó, không tính vào quota của bạn.
         */
        val yourStorageUsedBytes: Long,
    ) {
        /** Chỉ thẻ đang hoạt động của chủ sở hữu mới bấm vào chi tiết được. */
        val isOpenable: Boolean
            get() = role == SpaceRole.OWNER && status == SpaceStatus.ACTIVE
    }

    val spaces: List<DemoSpace> = listOf(
        DemoSpace(
            id = 1, nameRes = R.string.space_demo_family, role = SpaceRole.OWNER,
            status = SpaceStatus.ACTIVE, memberCount = 2,
            yourStorageUsedBytes = OWNED_SPACE_OWNER_USED_BYTES,
        ),
        DemoSpace(
            id = 2, nameRes = R.string.space_demo_partner, role = SpaceRole.MEMBER,
            status = SpaceStatus.ACTIVE, memberCount = 2, yourStorageUsedBytes = 536_870_912L,
        ),
        DemoSpace(
            id = 3, nameRes = R.string.space_demo_group, role = SpaceRole.MEMBER,
            status = SpaceStatus.PAUSED, memberCount = 4, yourStorageUsedBytes = 268_435_456L,
        ),
        DemoSpace(
            id = 4, nameRes = R.string.space_demo_invite, role = SpaceRole.INVITEE,
            status = SpaceStatus.INVITE_PENDING, memberCount = 2, yourStorageUsedBytes = 0L,
        ),
    )

    /** Space duy nhất mở được chi tiết trong bản demo. */
    val openableSpace: DemoSpace
        get() = spaces.firstOrNull { it.isOpenable } ?: spaces.first()
}
