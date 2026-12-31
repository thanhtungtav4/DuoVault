package com.duovault.app.feature.shell

import androidx.compose.foundation.background
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.duovault.app.R
import com.duovault.app.ui.components.PrimaryButton
import com.duovault.app.ui.theme.DuoVaultColors
import com.duovault.app.ui.theme.DuoVaultTheme

/** Cổng khóa: trạng thái mặc định mỗi lần mở app. Bản demo chưa có xác thực thật. */
@Composable
fun LockGateScreen(onUnlock: () -> Unit, onTour: (() -> Unit)? = null, onDevLogin: (() -> Unit)? = null, onDevVault: (() -> Unit)? = null) {
    Column(
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
        modifier = Modifier
            .fillMaxSize()
            .background(DuoVaultColors.Background)
            .safeDrawingPadding()
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
    ) {
        // Huy hiệu chữ cái đầu, chỉ trang trí; tiêu đề chữ bên dưới mới là thông tin.
        Text(
            text = "D",
            style = MaterialTheme.typography.headlineLarge,
            fontWeight = FontWeight.Bold,
            color = DuoVaultColors.OnAccent,
            textAlign = TextAlign.Center,
            modifier = Modifier
                .size(64.dp)
                .background(DuoVaultColors.Accent, RoundedCornerShape(16.dp))
                .padding(top = 14.dp)
                .clearAndSetSemantics {},
        )
        Spacer(Modifier.height(16.dp))
        Text(
            text = stringResource(R.string.home_title),
            style = MaterialTheme.typography.displaySmall,
            fontWeight = FontWeight.SemiBold,
            color = DuoVaultColors.Text,
            modifier = Modifier.semantics { heading() },
        )
        Spacer(Modifier.height(16.dp))
        Text(
            text = stringResource(R.string.lock_heading),
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.SemiBold,
            color = DuoVaultColors.Text,
            modifier = Modifier.semantics { heading() },
        )
        Spacer(Modifier.height(8.dp))
        Text(
            text = stringResource(R.string.lock_body),
            style = MaterialTheme.typography.bodyLarge,
            color = DuoVaultColors.TextSecondary,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(24.dp))
        if (onTour != null) {
            TextButton(onClick = onTour) { Text("Dữ liệu mẫu · Bắt đầu", color = DuoVaultColors.Accent) }
        }
        PrimaryButton(titleRes = R.string.lock_unlock, onClick = onUnlock)
        if (onDevLogin != null) {
            TextButton(onClick = onDevLogin) { Text(stringResource(R.string.dev_otp_open), color = DuoVaultColors.Accent) }
        }
        if (onDevVault != null) {
            TextButton(onClick = onDevVault) { Text(stringResource(R.string.dev_vault_open), color = DuoVaultColors.Accent) }
        }
        Spacer(Modifier.height(16.dp))
        Text(
            text = stringResource(R.string.lock_note),
            style = MaterialTheme.typography.bodyMedium,
            color = DuoVaultColors.Warning,
            textAlign = TextAlign.Center,
        )
    }
}

@Preview
@Composable
private fun LockGateScreenPreview() {
    DuoVaultTheme {
        LockGateScreen(onUnlock = {})
    }
}
