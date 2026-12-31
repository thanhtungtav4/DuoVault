package com.duovault.app.feature.shell

import androidx.activity.compose.BackHandler
import androidx.compose.runtime.remember
import androidx.compose.runtime.mutableStateOf
import com.duovault.app.feature.journey.JourneyScreen
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.duovault.app.R
import com.duovault.app.feature.devlogin.DevOtpPhase
import com.duovault.app.feature.devlogin.DevOtpScreen
import com.duovault.app.feature.devlogin.DevOtpViewModel
import com.duovault.app.feature.devvault.DevVaultPicker
import com.duovault.app.feature.devvault.DevVaultScreen
import com.duovault.app.feature.devvault.DevVaultViewModel
import com.duovault.app.feature.devvault.devVaultFactory
import com.duovault.app.feature.settings.QuotaScreen
import com.duovault.app.feature.settings.SettingsScreen
import com.duovault.app.feature.shared.DemoData
import com.duovault.app.feature.space.SpaceDetailScreen
import com.duovault.app.feature.space.SpaceScreen
import com.duovault.app.feature.vault.VaultScreen
import com.duovault.app.ui.theme.DuoVaultColors
import com.duovault.app.ui.theme.DuoVaultTheme

/**
 * Khung ứng dụng: cổng khóa, hoặc tab Két/Space/Cài đặt kèm màn chi tiết.
 * Điều hướng hoàn toàn bằng trạng thái của ShellViewModel.
 */
@Composable
internal fun ShellScreen(
    model: ShellViewModel = viewModel(),
    otpModel: DevOtpViewModel = viewModel(),
    devVaultModel: DevVaultViewModel = viewModel(factory = devVaultFactory),
) {
    val tour = remember { mutableStateOf(false) }
    val state by model.state.collectAsState()
    val covered by model.privacyCovered.collectAsState()
    val otpState by otpModel.state.collectAsState()
    val devVaultVisible by devVaultModel.isVisible.collectAsState()
    DevVaultPicker(devVaultModel)
    // The covered branch never composes vault content or unlock controls.
    // FLAG_SECURE still protects platform screenshots and Recents snapshots.
    if (covered) {
        Box(
            modifier = Modifier.fillMaxSize().background(DuoVaultColors.Background),
            contentAlignment = Alignment.Center,
        ) {
            Text(stringResource(R.string.app_name), color = DuoVaultColors.Text)
        }
        return
    }

    if (state.isLocked) {
        if (otpState.phase != DevOtpPhase.CLOSED) {
            DevOtpScreen(otpModel)
        } else if (devVaultVisible) {
            DevVaultScreen(devVaultModel)
        } else {
            LockGateScreen(
                onUnlock = { tour.value = false; model.unlockDemo() },
                onTour = { tour.value = true; model.unlockDemo() },
                onDevLogin = if (otpModel.canOpen()) otpModel::open else null,
                onDevVault = if (devVaultModel.canOpen()) { { devVaultModel.open() } } else null,
            )
        }
        return
    }

    if (tour.value) {
        JourneyScreen(model::lock)
        return
    }

    // Back hệ thống: đang ở màn chi tiết thì đóng chi tiết, ở tab gốc thì khóa két
    // thay vì thoát app trong lúc két đang mở.
    BackHandler {
        if (state.detail != ShellDetail.NONE) {
            model.closeDetail()
        } else {
            model.lock()
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(DuoVaultColors.Background)
            .safeDrawingPadding(),
    ) {
        ShellHeader(state = state, model = model)
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth(),
        ) {
            when (state.detail) {
                ShellDetail.SPACE -> SpaceDetailScreen(space = DemoData.openableSpace)
                ShellDetail.QUOTA -> QuotaScreen()
                ShellDetail.NONE -> when (state.tab) {
                    ShellTab.VAULT -> VaultScreen(model = model)
                    ShellTab.SPACES -> SpaceScreen(model = model)
                    ShellTab.SETTINGS -> SettingsScreen(model = model)
                }
            }
        }
        ShellTabBar(state = state, onSelectTab = model::selectTab)
    }
}

@Composable
private fun ShellHeader(state: ShellState, model: ShellViewModel) {
    val lockLabel = stringResource(R.string.a11y_lock)
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp),
    ) {
        if (state.detail != ShellDetail.NONE) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .clickable(role = Role.Button, onClick = model::closeDetail)
                    .heightIn(min = 48.dp)
                    .padding(horizontal = 8.dp, vertical = 12.dp),
            ) {
                // Glyph mũi tên chỉ trang trí; chữ "Quay lại" mới là nhãn nút.
                Text(
                    text = "‹",
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.SemiBold,
                    color = DuoVaultColors.Accent,
                    modifier = Modifier.clearAndSetSemantics {},
                )
                Spacer(Modifier.width(4.dp))
                Text(
                    text = stringResource(R.string.common_back),
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.SemiBold,
                    color = DuoVaultColors.Accent,
                )
            }
            Spacer(Modifier.width(8.dp))
        }
        Text(
            text = stringResource(headerTitleRes(state)),
            style = MaterialTheme.typography.titleLarge,
            fontWeight = FontWeight.SemiBold,
            color = DuoVaultColors.Text,
            modifier = Modifier
                .weight(1f)
                .semantics { heading() },
        )
        Text(
            text = stringResource(R.string.common_lock),
            style = MaterialTheme.typography.bodyLarge,
            fontWeight = FontWeight.SemiBold,
            color = DuoVaultColors.Text,
            modifier = Modifier
                .background(DuoVaultColors.Surface2, RoundedCornerShape(percent = 50))
                .clickable(
                    role = Role.Button,
                    onClickLabel = lockLabel,
                    onClick = model::lock,
                )
                .heightIn(min = 48.dp)
                .padding(horizontal = 16.dp, vertical = 12.dp),
        )
    }
}

private fun headerTitleRes(state: ShellState): Int = when (state.detail) {
    ShellDetail.SPACE -> R.string.space_detail_title
    ShellDetail.QUOTA -> R.string.quota_title
    ShellDetail.NONE -> when (state.tab) {
        ShellTab.VAULT -> R.string.vault_title
        ShellTab.SPACES -> R.string.spaces_title
        ShellTab.SETTINGS -> R.string.settings_title
    }
}

/** Thanh tab: chữ + chỉ báo active (gạch + đậm + trạng thái a11y), không chỉ dựa vào màu. */
@Composable
private fun ShellTabBar(state: ShellState, onSelectTab: (ShellTab) -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(DuoVaultColors.Surface1)
            .padding(horizontal = 8.dp, vertical = 8.dp),
    ) {
        TabButton(
            titleRes = R.string.tab_vault,
            isActive = state.tab == ShellTab.VAULT,
            onClick = { onSelectTab(ShellTab.VAULT) },
            modifier = Modifier.weight(1f),
        )
        TabButton(
            titleRes = R.string.tab_spaces,
            isActive = state.tab == ShellTab.SPACES,
            onClick = { onSelectTab(ShellTab.SPACES) },
            modifier = Modifier.weight(1f),
        )
        TabButton(
            titleRes = R.string.tab_settings,
            isActive = state.tab == ShellTab.SETTINGS,
            onClick = { onSelectTab(ShellTab.SETTINGS) },
            modifier = Modifier.weight(1f),
        )
    }
}

@Composable
private fun TabButton(
    titleRes: Int,
    isActive: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val stateText = stringResource(
        if (isActive) R.string.a11y_selected else R.string.a11y_not_selected,
    )
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        modifier = modifier
            .selectable(selected = isActive, role = Role.Tab, onClick = onClick)
            .semantics { stateDescription = stateText }
            .heightIn(min = 52.dp)
            .padding(vertical = 6.dp),
    ) {
        Box(
            modifier = Modifier
                .width(24.dp)
                .height(3.dp)
                .background(
                    color = if (isActive) DuoVaultColors.Accent else Color.Transparent,
                    shape = RoundedCornerShape(percent = 50),
                ),
        )
        Spacer(Modifier.height(4.dp))
        Text(
            text = stringResource(titleRes),
            style = MaterialTheme.typography.bodyLarge,
            fontWeight = if (isActive) FontWeight.Bold else FontWeight.Normal,
            color = if (isActive) DuoVaultColors.Accent else DuoVaultColors.TextSecondary,
        )
    }
}

@Preview
@Composable
private fun ShellScreenPreview() {
    DuoVaultTheme {
        ShellScreen(ShellViewModel().apply { onActivityResumed() })
    }
}
