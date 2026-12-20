package com.duovault.app.feature.settings

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.duovault.app.R
import com.duovault.app.feature.shared.ByteFormatting
import com.duovault.app.feature.shared.DemoData
import com.duovault.app.ui.components.InfoRow
import com.duovault.app.ui.theme.DuoVaultColors

/** Màn gói & dung lượng (số liệu mẫu). Giá chưa công bố, không có nút mua. */
@Composable
fun QuotaScreen() {
    Column(
        verticalArrangement = Arrangement.spacedBy(16.dp),
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
    ) {
        Column(
            verticalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier
                .fillMaxWidth()
                .background(DuoVaultColors.Surface1, RoundedCornerShape(16.dp))
                // Thẻ tóm tắt tĩnh đọc thành một nút duy nhất: phần trăm + đã dùng.
                .semantics(mergeDescendants = true) {}
                .padding(16.dp),
        ) {
            Text(
                text = stringResource(
                    R.string.quota_percent_format,
                    DemoData.ownedSpaceUsedPercent,
                ),
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                color = DuoVaultColors.Text,
            )
            UsageBar()
            Text(
                text = stringResource(
                    R.string.quota_used_format,
                    ByteFormatting.gibibytesWithBytes(DemoData.ownedSpaceUsedBytes),
                ),
                style = MaterialTheme.typography.bodyMedium,
                color = DuoVaultColors.TextSecondary,
            )
            // Đối chiếu tổng đã dùng: phần của chủ + phần của thành viên còn lại.
            Text(
                text = stringResource(
                    R.string.quota_used_breakdown_format,
                    ByteFormatting.gibibytes(DemoData.OWNED_SPACE_OWNER_USED_BYTES),
                    ByteFormatting.gibibytes(DemoData.OWNED_SPACE_MEMBERS_USED_BYTES),
                ),
                style = MaterialTheme.typography.bodyMedium,
                color = DuoVaultColors.TextSecondary,
            )
        }
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(DuoVaultColors.Surface1, RoundedCornerShape(16.dp))
                .padding(horizontal = 16.dp),
        ) {
            InfoRow(
                titleRes = R.string.quota_total,
                value = ByteFormatting.gibibytesWithBytes(DemoData.OWNED_SPACE_TOTAL_BYTES),
            )
            HorizontalDivider(color = DuoVaultColors.Surface3)
            InfoRow(
                titleRes = R.string.quota_remaining,
                value = ByteFormatting.gibibytesWithBytes(DemoData.ownedSpaceRemainingBytes),
            )
            HorizontalDivider(color = DuoVaultColors.Surface3)
            InfoRow(
                titleRes = R.string.quota_member_cap,
                value = ByteFormatting.gibibytesWithBytes(DemoData.NON_OWNER_MEMBER_CAP_BYTES),
            )
            HorizontalDivider(color = DuoVaultColors.Surface3)
            InfoRow(
                titleRes = R.string.quota_owned,
                value = stringResource(
                    R.string.quota_slots_format,
                    DemoData.ownedSpaceCount,
                    DemoData.OWNED_SPACE_LIMIT,
                ),
            )
            HorizontalDivider(color = DuoVaultColors.Surface3)
            InfoRow(
                titleRes = R.string.quota_joined,
                value = stringResource(
                    R.string.quota_slots_format,
                    DemoData.joinedSpaceCount,
                    DemoData.JOINED_SPACE_LIMIT,
                ),
            )
            HorizontalDivider(color = DuoVaultColors.Surface3)
            InfoRow(
                titleRes = R.string.quota_price,
                value = stringResource(R.string.quota_price_value),
            )
        }
        Text(
            text = stringResource(R.string.quota_note),
            style = MaterialTheme.typography.bodyMedium,
            color = DuoVaultColors.Warning,
        )
    }
}

/** Thanh dung lượng chỉ là hình minh họa; phần trăm chữ đi kèm mới là thông tin. */
@Composable
private fun UsageBar() {
    val fraction = if (DemoData.OWNED_SPACE_TOTAL_BYTES > 0) {
        DemoData.ownedSpaceUsedBytes.toFloat() / DemoData.OWNED_SPACE_TOTAL_BYTES.toFloat()
    } else {
        0f
    }
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(8.dp)
            .background(DuoVaultColors.Surface3, RoundedCornerShape(percent = 50))
            .clearAndSetSemantics {},
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth(fraction)
                .height(8.dp)
                .background(DuoVaultColors.Accent, RoundedCornerShape(percent = 50)),
        )
    }
}
