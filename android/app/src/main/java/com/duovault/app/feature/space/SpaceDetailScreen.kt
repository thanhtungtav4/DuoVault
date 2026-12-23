package com.duovault.app.feature.space

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.duovault.app.R
import com.duovault.app.feature.shared.ByteFormatting
import com.duovault.app.feature.shared.DemoData
import com.duovault.app.ui.components.InfoRow
import com.duovault.app.ui.components.TextChip
import com.duovault.app.ui.theme.DuoVaultColors

/** Chi tiết Space rút gọn của bản demo: chỉ đọc, chưa có thao tác thật. */
@Composable
fun SpaceDetailScreen(space: DemoData.DemoSpace) {
    Column(
        verticalArrangement = Arrangement.spacedBy(16.dp),
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
    ) {
        Text(
            text = stringResource(space.nameRes),
            style = MaterialTheme.typography.titleLarge,
            fontWeight = FontWeight.SemiBold,
            color = DuoVaultColors.Text,
            modifier = Modifier.semantics { heading() },
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextChip(
                titleRes = space.role.titleRes,
                emphasized = space.role == DemoData.SpaceRole.OWNER,
            )
            TextChip(titleRes = space.status.titleRes)
        }
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(DuoVaultColors.Surface1, RoundedCornerShape(16.dp))
                .padding(horizontal = 16.dp),
        ) {
            InfoRow(
                titleRes = R.string.space_detail_members,
                value = pluralStringResource(
                    R.plurals.space_detail_members_count,
                    space.memberCount,
                    space.memberCount,
                ),
            )
            HorizontalDivider(color = DuoVaultColors.Surface3)
            InfoRow(
                titleRes = R.string.space_detail_storage,
                value = ByteFormatting.gibibytes(space.yourStorageUsedBytes),
            )
            HorizontalDivider(color = DuoVaultColors.Surface3)
            InfoRow(
                titleRes = R.string.quota_member_cap,
                value = ByteFormatting.gibibytesWithBytes(DemoData.NON_OWNER_MEMBER_CAP_BYTES),
            )
        }
        Text(
            text = stringResource(R.string.space_detail_note),
            style = MaterialTheme.typography.bodyMedium,
            color = DuoVaultColors.Warning,
        )
    }
}
