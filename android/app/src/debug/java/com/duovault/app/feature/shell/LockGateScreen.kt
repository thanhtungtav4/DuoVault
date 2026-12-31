package com.duovault.app.feature.shell

import androidx.compose.foundation.background
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.duovault.app.R
import com.duovault.app.feature.journey.ArtIcon
import com.duovault.app.feature.journey.Dial
import com.duovault.app.ui.components.PrimaryButton
import com.duovault.app.ui.theme.DuoVaultColors
import com.duovault.app.ui.theme.DuoVaultTheme

/** Cổng khóa: trạng thái mặc định mỗi lần mở app. Bản demo chưa có xác thực thật. */
@Composable
fun LockGateScreen(onUnlock: () -> Unit, onTour: (() -> Unit)? = null, onDevLogin: (() -> Unit)? = null, onDevVault: (() -> Unit)? = null) {
    BoxWithConstraints(
        Modifier.fillMaxSize().background(DuoVaultColors.Background).safeDrawingPadding(),
    ) {
        val availableHeight = maxHeight
        Column(
            verticalArrangement = Arrangement.spacedBy(12.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState())
                .heightIn(min = availableHeight).padding(24.dp),
        ) {
            Text(
                text = stringResource(R.string.home_title),
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                color = DuoVaultColors.Accent,
                modifier = Modifier.semantics { heading() },
            )
            Spacer(Modifier.weight(1f))
            Dial("◇")
            Text(
                text = stringResource(R.string.lock_heading),
                style = MaterialTheme.typography.headlineLarge,
                fontWeight = FontWeight.Bold,
                color = DuoVaultColors.Text,
                textAlign = TextAlign.Center,
                modifier = Modifier.fillMaxWidth().semantics { heading() },
            )
            Text(
                text = stringResource(R.string.lock_body),
                style = MaterialTheme.typography.bodyLarge,
                color = DuoVaultColors.TextSecondary,
                textAlign = TextAlign.Center,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.weight(1f))
            if (onTour != null) {
                SecondaryLockAction("Dữ liệu mẫu · Bắt đầu", R.drawable.journey_grid, onTour)
            }
            if (onDevVault != null) {
                SecondaryLockAction(stringResource(R.string.dev_vault_open), R.drawable.journey_shield, onDevVault)
            }
            if (onDevLogin != null) {
                SecondaryLockAction(stringResource(R.string.dev_otp_open), R.drawable.journey_mail, onDevLogin)
            }
            Text(
                text = stringResource(R.string.lock_note),
                style = MaterialTheme.typography.bodyMedium,
                color = DuoVaultColors.Warning,
                textAlign = TextAlign.Center,
                modifier = Modifier.fillMaxWidth(),
            )
            PrimaryButton(titleRes = R.string.lock_unlock, onClick = onUnlock)
        }
    }
}

@Composable
private fun SecondaryLockAction(title: String, icon: Int, onClick: () -> Unit) {
    TextButton(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        shape = RoundedCornerShape(16.dp),
        colors = ButtonDefaults.textButtonColors(
            containerColor = DuoVaultColors.Surface1,
            contentColor = DuoVaultColors.Text,
        ),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
    ) {
        Row(
            Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            ArtIcon(icon, DuoVaultColors.Accent, Modifier.size(22.dp))
            Text(title, Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge,
                fontWeight = FontWeight.SemiBold)
            ArtIcon(R.drawable.journey_back, DuoVaultColors.TextSecondary, Modifier.size(16.dp).rotate(180f))
        }
    }
}

@Preview
@Composable
private fun LockGateScreenPreview() {
    DuoVaultTheme {
        LockGateScreen(onUnlock = {}, onTour = {})
    }
}
