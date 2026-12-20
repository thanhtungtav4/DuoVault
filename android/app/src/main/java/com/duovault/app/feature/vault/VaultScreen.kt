package com.duovault.app.feature.vault

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.GridItemSpan
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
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

/** Tab Két: lưới ô màu giả, chưa bấm được. Rỗng/lỗi vào bằng chip Demo. */
@Composable
fun VaultScreen(model: ShellViewModel) {
    val state by model.state.collectAsState()

    LazyVerticalGrid(
        columns = GridCells.Fixed(2),
        contentPadding = PaddingValues(16.dp),
        horizontalArrangement = Arrangement.spacedBy(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
        modifier = Modifier.fillMaxSize(),
    ) {
        item(span = { GridItemSpan(maxLineSpan) }) {
            DemoStateChips(
                onShowEmpty = model::showEmptyDemo,
                onShowError = model::showErrorDemo,
            )
        }
        when (state.content) {
            ShellContentState.CONTENT -> {
                item(span = { GridItemSpan(maxLineSpan) }) {
                    Text(
                        text = stringResource(R.string.vault_note),
                        style = MaterialTheme.typography.bodyMedium,
                        color = DuoVaultColors.TextSecondary,
                    )
                }
                items(DemoData.vaultTiles, key = { it.id }) { tile ->
                    VaultTileCard(tile)
                }
            }
            ShellContentState.EMPTY -> item(span = { GridItemSpan(maxLineSpan) }) {
                StatePlaceholder(
                    titleRes = R.string.empty_vault_title,
                    bodyRes = R.string.empty_vault_body,
                    actionTitleRes = R.string.empty_action,
                    onAction = model::restoreDemoContent,
                )
            }
            ShellContentState.ERROR -> item(span = { GridItemSpan(maxLineSpan) }) {
                StatePlaceholder(
                    titleRes = R.string.error_title,
                    bodyRes = R.string.error_body,
                    actionTitleRes = R.string.error_action,
                    onAction = model::restoreDemoContent,
                )
            }
        }
    }
}

/** Ô giả không phải nút bấm; loại mục có nhãn chữ đi kèm màu. */
@Composable
private fun VaultTileCard(tile: DemoData.VaultTile) {
    Column(
        verticalArrangement = Arrangement.spacedBy(8.dp),
        modifier = Modifier
            .fillMaxWidth()
            .background(DuoVaultColors.Surface1, RoundedCornerShape(16.dp))
            // Thẻ tĩnh đọc thành một nút duy nhất: "Mục mẫu N, loại mục".
            .semantics(mergeDescendants = true) {}
            .padding(8.dp),
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(84.dp)
                .background(Color(tile.colorHex), RoundedCornerShape(12.dp))
                .clearAndSetSemantics {},
        )
        Text(
            text = stringResource(R.string.vault_tile_title_format, tile.id),
            style = MaterialTheme.typography.bodyLarge,
            fontWeight = FontWeight.SemiBold,
            color = DuoVaultColors.Text,
        )
        TextChip(titleRes = tile.kind.titleRes)
    }
}
