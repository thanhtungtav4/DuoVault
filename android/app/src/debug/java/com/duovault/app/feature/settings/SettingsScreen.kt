package com.duovault.app.feature.settings

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.duovault.app.R
import com.duovault.app.feature.shared.AppVersion
import com.duovault.app.feature.shared.ByteFormatting
import com.duovault.app.feature.shared.DemoData
import com.duovault.app.feature.shell.ShellViewModel
import com.duovault.app.ui.components.InfoRow
import com.duovault.app.ui.theme.DuoVaultColors

/**
 * Tab Cài đặt tĩnh của bản demo: không công tắc vân tay/sinh trắc học.
 * Chỉ hàng Gói & dung lượng bấm được, dẫn sang màn dung lượng.
 */
@Composable
fun SettingsScreen(model: ShellViewModel) {
    // Phiên bản đọc từ package đã cài; không khai báo thì hiện chưa rõ.
    val context = LocalContext.current
    val versionName = remember(context) { AppVersion.packageVersionName(context) }
    Column(
        verticalArrangement = Arrangement.spacedBy(16.dp),
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(DuoVaultColors.Surface1, RoundedCornerShape(16.dp))
                .padding(horizontal = 16.dp),
        ) {
            InfoRow(
                titleRes = R.string.settings_account,
                value = stringResource(R.string.settings_account_value),
            )
            HorizontalDivider(color = DuoVaultColors.Surface3)
            InfoRow(
                titleRes = R.string.settings_biometric,
                value = stringResource(R.string.settings_biometric_value),
            )
            HorizontalDivider(color = DuoVaultColors.Surface3)
            InfoRow(
                titleRes = R.string.settings_plan,
                value = ByteFormatting.gibibytes(DemoData.OWNED_SPACE_TOTAL_BYTES),
                onClick = model::openQuota,
            )
            HorizontalDivider(color = DuoVaultColors.Surface3)
            InfoRow(
                titleRes = R.string.settings_version,
                value = versionName
                    ?: stringResource(R.string.settings_version_unknown),
            )
        }
        Text(
            text = stringResource(R.string.settings_note),
            style = MaterialTheme.typography.bodyMedium,
            color = DuoVaultColors.TextSecondary,
        )
    }
}
