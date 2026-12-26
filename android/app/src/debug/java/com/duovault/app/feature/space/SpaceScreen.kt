package com.duovault.app.feature.space

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.duovault.app.R
import com.duovault.app.feature.shared.DemoData
import com.duovault.app.feature.shell.ShellContentState
import com.duovault.app.feature.shell.ShellViewModel
import com.duovault.app.ui.components.DemoStateChips
import com.duovault.app.ui.components.StatePlaceholder
import com.duovault.app.ui.components.TextChip
import com.duovault.app.ui.theme.DuoVaultColors

/**
 * Tab Space: thẻ giả kèm chip chữ vai trò/trạng thái.
 * Chỉ thẻ đang hoạt động của chủ sở hữu mới bấm vào chi tiết được.
 */
@Composable
fun SpaceScreen(model: ShellViewModel) {
    val state by model.state.collectAsState()

    Column(
        verticalArrangement = Arrangement.spacedBy(16.dp),
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
    ) {
        DemoStateChips(
            onShowEmpty = model::showEmptyDemo,
            onShowError = model::showErrorDemo,
        )
        when (state.content) {
            ShellContentState.CONTENT -> {
                Text(
                    text = stringResource(
                        R.string.spaces_slots_format,
                        DemoData.ownedSpaceCount,
                        DemoData.OWNED_SPACE_LIMIT,
                        DemoData.joinedSpaceCount,
                        DemoData.JOINED_SPACE_LIMIT,
                    ),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = DuoVaultColors.TextSecondary,
                )
                DemoData.spaces.forEach { space ->
                    SpaceCard(space = space, onOpen = model::openSpaceDetail)
                }
            }
            ShellContentState.EMPTY -> StatePlaceholder(
                titleRes = R.string.empty_spaces_title,
                bodyRes = R.string.empty_spaces_body,
                actionTitleRes = R.string.empty_action,
                onAction = model::restoreDemoContent,
            )
            ShellContentState.ERROR -> StatePlaceholder(
                titleRes = R.string.error_title,
                bodyRes = R.string.error_body,
                actionTitleRes = R.string.error_action,
                onAction = model::restoreDemoContent,
            )
        }
    }
}

@Composable
private fun SpaceCard(space: DemoData.DemoSpace, onOpen: () -> Unit) {
    val hint = stringResource(R.string.common_open_hint)
    var modifier = Modifier
        .fillMaxWidth()
        .background(DuoVaultColors.Surface1, RoundedCornerShape(16.dp))
    modifier = if (space.isOpenable) {
        modifier.clickable(
            role = Role.Button,
            onClickLabel = hint,
            onClick = onOpen,
        )
    } else {
        // Thẻ tĩnh đọc thành một nút duy nhất thay vì từng dòng rời.
        modifier.semantics(mergeDescendants = true) {}
    }
    Column(
        verticalArrangement = Arrangement.spacedBy(8.dp),
        modifier = modifier.padding(16.dp),
    ) {
        Row(modifier = Modifier.fillMaxWidth()) {
            Text(
                text = stringResource(space.nameRes),
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                color = DuoVaultColors.Text,
                modifier = Modifier.weight(1f),
            )
            if (space.isOpenable) {
                // Glyph mũi tên chỉ trang trí; gợi ý chạm đã nằm ở onClickLabel.
                Text(
                    text = "›",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = DuoVaultColors.TextTertiary,
                    modifier = Modifier.clearAndSetSemantics {},
                )
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextChip(
                titleRes = space.role.titleRes,
                emphasized = space.role == DemoData.SpaceRole.OWNER,
            )
            TextChip(titleRes = space.status.titleRes)
        }
        Text(
            text = stringResource(
                if (space.isOpenable) R.string.space_openable else R.string.space_not_openable,
            ),
            style = MaterialTheme.typography.bodyMedium,
            color = DuoVaultColors.TextSecondary,
        )
    }
}
