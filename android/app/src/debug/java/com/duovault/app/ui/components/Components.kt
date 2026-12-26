package com.duovault.app.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.duovault.app.R
import com.duovault.app.ui.theme.DuoVaultColors

private val CapsuleShape = RoundedCornerShape(percent = 50)
private val CardShape = RoundedCornerShape(16.dp)

/**
 * Nhãn chữ nhỏ (vai trò, trạng thái, loại mục): trạng thái luôn đọc được bằng chữ,
 * không chỉ bằng màu.
 */
@Composable
fun TextChip(titleRes: Int, emphasized: Boolean = false) {
    Text(
        text = stringResource(titleRes),
        style = MaterialTheme.typography.labelMedium,
        fontWeight = FontWeight.SemiBold,
        color = if (emphasized) DuoVaultColors.OnAccent else DuoVaultColors.TextSecondary,
        modifier = Modifier
            .background(
                color = if (emphasized) DuoVaultColors.Accent else DuoVaultColors.Surface3,
                shape = CapsuleShape,
            )
            .padding(horizontal = 8.dp, vertical = 4.dp),
    )
}

/** Nút hành động chính, vùng chạm cao tối thiểu 48dp, chữ theo cỡ chữ hệ thống. */
@Composable
fun PrimaryButton(titleRes: Int, onClick: () -> Unit) {
    Button(
        onClick = onClick,
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = DuoVaultColors.Accent,
            contentColor = DuoVaultColors.OnAccent,
        ),
    ) {
        Text(
            text = stringResource(titleRes),
            style = MaterialTheme.typography.bodyLarge,
            fontWeight = FontWeight.SemiBold,
        )
    }
}

/**
 * Hai chip Demo để vào trạng thái rỗng/lỗi của tab danh sách.
 * Thoát bằng hành động chính trên màn rỗng/lỗi, không thoát bằng chip.
 */
@Composable
fun DemoStateChips(onShowEmpty: () -> Unit, onShowError: () -> Unit) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        // Nhãn "Demo" chỉ trang trí: mỗi chip đã tự ghi "(demo)" trong tên nút.
        Text(
            text = stringResource(R.string.common_demo),
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.SemiBold,
            color = DuoVaultColors.TextTertiary,
            modifier = Modifier.clearAndSetSemantics {},
        )
        DemoChip(titleRes = R.string.demo_chip_empty, onClick = onShowEmpty)
        DemoChip(titleRes = R.string.demo_chip_error, onClick = onShowError)
    }
}

@Composable
private fun DemoChip(titleRes: Int, onClick: () -> Unit) {
    Text(
        text = stringResource(titleRes),
        style = MaterialTheme.typography.labelMedium,
        fontWeight = FontWeight.SemiBold,
        color = DuoVaultColors.Warning,
        modifier = Modifier
            .background(DuoVaultColors.Surface2, CapsuleShape)
            .border(1.dp, DuoVaultColors.Warning.copy(alpha = 0.5f), CapsuleShape)
            .clickable(role = Role.Button, onClick = onClick)
            .heightIn(min = 48.dp)
            .padding(horizontal = 16.dp, vertical = 14.dp),
    )
}

/**
 * Màn rỗng/lỗi dùng chung. Hành động chính là lối thoát duy nhất về nội dung mẫu.
 * Nội dung lỗi không khẳng định dữ liệu trên đám mây còn nguyên.
 */
@Composable
fun StatePlaceholder(
    titleRes: Int,
    bodyRes: Int,
    actionTitleRes: Int,
    onAction: () -> Unit,
) {
    Column(
        verticalArrangement = Arrangement.spacedBy(16.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        modifier = Modifier
            .fillMaxWidth()
            .background(DuoVaultColors.Surface1, CardShape)
            .padding(24.dp),
    ) {
        Text(
            text = stringResource(titleRes),
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.SemiBold,
            color = DuoVaultColors.Text,
            textAlign = TextAlign.Center,
            modifier = Modifier.semantics { heading() },
        )
        Text(
            text = stringResource(bodyRes),
            style = MaterialTheme.typography.bodyLarge,
            color = DuoVaultColors.TextSecondary,
            textAlign = TextAlign.Center,
        )
        PrimaryButton(titleRes = actionTitleRes, onClick = onAction)
    }
}

/**
 * Hàng thông tin tĩnh (nhãn trái, giá trị phải) cho Cài đặt/chi tiết/dung lượng.
 * Hàng bấm được truyền [onClick]; hàng tĩnh không có nút bấm và không có công tắc.
 */
@Composable
fun InfoRow(titleRes: Int, value: String, onClick: (() -> Unit)? = null) {
    val hint = stringResource(R.string.common_open_hint)
    var modifier = Modifier
        .fillMaxWidth()
        .heightIn(min = 48.dp)
    modifier = if (onClick != null) {
        modifier.clickable(
            role = Role.Button,
            onClickLabel = hint,
            onClick = onClick,
        )
    } else {
        // Hàng tĩnh đọc thành một nút ngữ nghĩa duy nhất: "nhãn, giá trị".
        modifier.semantics(mergeDescendants = true) {}
    }
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = modifier.padding(vertical = 8.dp),
    ) {
        Text(
            text = stringResource(titleRes),
            style = MaterialTheme.typography.bodyLarge,
            color = DuoVaultColors.Text,
            modifier = Modifier.weight(1f),
        )
        Spacer(Modifier.width(16.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.bodyLarge,
            color = DuoVaultColors.TextSecondary,
            textAlign = TextAlign.End,
        )
        if (onClick != null) {
            Spacer(Modifier.width(8.dp))
            // Glyph mũi tên chỉ trang trí; gợi ý chạm đã nằm ở onClickLabel.
            Text(
                text = "›",
                style = MaterialTheme.typography.bodyLarge,
                fontWeight = FontWeight.SemiBold,
                color = DuoVaultColors.TextTertiary,
                modifier = Modifier.clearAndSetSemantics {},
            )
        }
    }
}
