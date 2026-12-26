package com.duovault.app.feature.shared

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Khóa số liệu mẫu của DemoData: hai nền (Android/iOS) phải giữ cùng một bộ số,
 * đổi số ở đây thì phải đổi cả bên iOS và ngược lại.
 */
class DemoDataTest {
    @Test
    fun quotaNumbersAreLocked() {
        // Quota phạm vi Space sở hữu: tổng 5 GiB, đã dùng 2 GiB gồm cả thành viên.
        assertEquals(5_368_709_120L, DemoData.OWNED_SPACE_TOTAL_BYTES)
        assertEquals(1_073_741_824L, DemoData.OWNED_SPACE_OWNER_USED_BYTES)
        assertEquals(1_073_741_824L, DemoData.OWNED_SPACE_MEMBERS_USED_BYTES)
        assertEquals(2_147_483_648L, DemoData.ownedSpaceUsedBytes)
        assertEquals(
            DemoData.OWNED_SPACE_OWNER_USED_BYTES + DemoData.OWNED_SPACE_MEMBERS_USED_BYTES,
            DemoData.ownedSpaceUsedBytes,
        )
        // Phần của chủ khớp dung lượng của bạn ở chi tiết Space sở hữu;
        // phần của thành viên còn lại không vượt trần thành viên không phải chủ.
        assertEquals(
            DemoData.OWNED_SPACE_OWNER_USED_BYTES,
            DemoData.openableSpace.yourStorageUsedBytes,
        )
        assertTrue(DemoData.OWNED_SPACE_MEMBERS_USED_BYTES <= DemoData.NON_OWNER_MEMBER_CAP_BYTES)
        assertEquals(1_342_177_280L, DemoData.NON_OWNER_MEMBER_CAP_BYTES)
        assertEquals(3_221_225_472L, DemoData.ownedSpaceRemainingBytes)
        assertEquals(40L, DemoData.ownedSpaceUsedPercent)
        assertEquals(1, DemoData.ownedSpaceCount)
        assertEquals(1, DemoData.OWNED_SPACE_LIMIT)
        // Lời mời chưa chấp nhận không tính suất tham gia: chỉ 2 Space đã là thành viên.
        assertEquals(2, DemoData.joinedSpaceCount)
        assertEquals(3, DemoData.JOINED_SPACE_LIMIT)
    }

    @Test
    fun vaultTilesAreLocked() {
        assertEquals(6, DemoData.vaultTiles.size)
        assertEquals(listOf(1, 2, 3, 4, 5, 6), DemoData.vaultTiles.map { it.id })
        assertEquals(
            listOf(
                DemoData.TileKind.PHOTO,
                DemoData.TileKind.VIDEO,
                DemoData.TileKind.DOCUMENT,
                DemoData.TileKind.PHOTO,
                DemoData.TileKind.PHOTO,
                DemoData.TileKind.VIDEO,
            ),
            DemoData.vaultTiles.map { it.kind },
        )
    }

    @Test
    fun spacesAreLocked() {
        assertEquals(4, DemoData.spaces.size)
        assertEquals(listOf(1, 2, 3, 4), DemoData.spaces.map { it.id })
        assertEquals(
            listOf(
                DemoData.SpaceRole.OWNER,
                DemoData.SpaceRole.MEMBER,
                DemoData.SpaceRole.MEMBER,
                DemoData.SpaceRole.INVITEE,
            ),
            DemoData.spaces.map { it.role },
        )
        assertEquals(
            listOf(
                DemoData.SpaceStatus.ACTIVE,
                DemoData.SpaceStatus.ACTIVE,
                DemoData.SpaceStatus.PAUSED,
                DemoData.SpaceStatus.INVITE_PENDING,
            ),
            DemoData.spaces.map { it.status },
        )
        assertEquals(listOf(2, 2, 4, 2), DemoData.spaces.map { it.memberCount })
        assertEquals(
            listOf(1_073_741_824L, 536_870_912L, 268_435_456L, 0L),
            DemoData.spaces.map { it.yourStorageUsedBytes },
        )
    }

    @Test
    fun exactlyOneSpaceIsOpenable() {
        val openable = DemoData.spaces.filter { it.isOpenable }
        assertEquals(1, openable.size)
        assertEquals(1, DemoData.openableSpace.id)
        assertTrue(DemoData.openableSpace.isOpenable)
        assertFalse(DemoData.spaces[1].isOpenable)
        assertFalse(DemoData.spaces[2].isOpenable)
        assertFalse(DemoData.spaces[3].isOpenable)
    }
}
