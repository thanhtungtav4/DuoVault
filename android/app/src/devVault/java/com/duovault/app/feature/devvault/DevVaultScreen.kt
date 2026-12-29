package com.duovault.app.feature.devvault

import android.text.format.Formatter
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.GridItemSpan
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.duovault.app.R
import com.duovault.app.ui.theme.DuoVaultColors
import uniffi.duovault_vault_dev.Photo
import uniffi.duovault_vault_dev.ScanProgress

/** Két thử trên emulator. Mật khẩu chỉ nằm trong `remember`, không lưu qua lần dựng lại. */
@Composable
internal fun DevVaultScreen(model: DevVaultViewModel) {
    val state by model.state.collectAsState()
    BackHandler { if (state.viewed != null) model.closeViewer() else model.close() }
    val viewed = state.viewed
    Column(
        modifier = Modifier.fillMaxSize().background(DuoVaultColors.Background).safeDrawingPadding().imePadding(),
    ) {
        if (viewed != null) {
            Viewer(model, state, viewed)
            return@Column
        }
        Header(state.busy, onLock = model::close)
        when (val page = state.page) {
            DevVaultPage.Closed, DevVaultPage.Opening -> Notice(state, Modifier.padding(24.dp))
            DevVaultPage.OpenFailed -> Column(Modifier.padding(24.dp)) {
                Notice(state)
                Action(R.string.devvault_retry, !state.busy) { model.open() }
            }
            DevVaultPage.Create -> CreateForm(model, state)
            is DevVaultPage.RecoveryKey -> RecoveryKey(model, state, page.key)
            DevVaultPage.Unlock -> UnlockForm(model, state)
            DevVaultPage.Photos -> Photos(model, state)
        }
    }
}

@Composable
private fun Header(busy: Boolean, onLock: () -> Unit) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
    ) {
        Text(
            stringResource(R.string.devvault_title), style = MaterialTheme.typography.titleLarge,
            fontWeight = FontWeight.SemiBold, color = DuoVaultColors.Text,
            modifier = Modifier.weight(1f).semantics { heading() },
        )
        if (busy) {
            Working(Modifier.size(24.dp))
            Spacer(Modifier.width(16.dp))
        }
        Button(
            onClick = onLock, modifier = Modifier.heightIn(min = 48.dp).testTag("devvault.lock"),
            colors = ButtonDefaults.buttonColors(containerColor = DuoVaultColors.Surface2, contentColor = DuoVaultColors.Text),
        ) { Text(stringResource(R.string.common_lock), style = MaterialTheme.typography.bodyLarge) }
    }
}

@Composable
private fun Working(modifier: Modifier = Modifier) {
    val label = stringResource(R.string.devvault_working)
    CircularProgressIndicator(color = DuoVaultColors.Accent, modifier = modifier.semantics { contentDescription = label })
}

@Composable
private fun Form(titleRes: Int, bodyRes: Int, fields: @Composable ColumnScope.() -> Unit) {
    Column(
        verticalArrangement = Arrangement.spacedBy(16.dp),
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
    ) {
        Text(
            stringResource(titleRes), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold,
            color = DuoVaultColors.Text, modifier = Modifier.semantics { heading() },
        )
        Text(stringResource(bodyRes), style = MaterialTheme.typography.bodyLarge, color = DuoVaultColors.TextSecondary)
        fields()
    }
}

/**
 * Kiểu ô mật khẩu cũng tắt gợi ý và việc học từ của bàn phím, kể cả khi đang hiện chữ.
 * Nút hiện để người dùng thấy bàn phím Telex có đổi chữ mình gõ hay không.
 */
@Composable
private fun SecretField(titleRes: Int, tag: String, value: String, enabled: Boolean, onChange: (String) -> Unit) {
    var shown by remember(titleRes) { mutableStateOf(false) }
    val title = stringResource(titleRes)
    val toggle = stringResource(if (shown) R.string.devvault_hide else R.string.devvault_show)
    OutlinedTextField(
        value = value, onValueChange = onChange, label = { Text(title) }, singleLine = true,
        enabled = enabled,
        visualTransformation = if (shown) VisualTransformation.None else PasswordVisualTransformation(),
        trailingIcon = {
            TextButton(
                onClick = { shown = !shown }, enabled = enabled,
                modifier = Modifier.testTag("$tag.toggle").semantics { contentDescription = "$toggle $title" },
            ) { Text(toggle, color = DuoVaultColors.Accent) }
        },
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
        modifier = Modifier.fillMaxWidth().testTag(tag),
    )
}

@Composable
private fun Action(titleRes: Int, enabled: Boolean, onClick: () -> Unit) {
    Button(
        onClick = onClick, enabled = enabled, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        colors = ButtonDefaults.buttonColors(containerColor = DuoVaultColors.Accent, contentColor = DuoVaultColors.OnAccent),
    ) { Text(stringResource(titleRes), style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold) }
}

@Composable
private fun Notice(state: DevVaultUiState, modifier: Modifier = Modifier) {
    state.notice?.let {
        Text(
            stringResource(it), style = MaterialTheme.typography.bodyLarge, color = DuoVaultColors.Warning,
            modifier = modifier.testTag("devvault.notice").semantics { liveRegion = LiveRegionMode.Polite },
        )
    }
}

@Composable
private fun CreateForm(model: DevVaultViewModel, state: DevVaultUiState) {
    var password by remember { mutableStateOf("") }
    var confirmation by remember { mutableStateOf("") }
    Form(R.string.devvault_create_title, R.string.devvault_create_body) {
        SecretField(R.string.devvault_password, "devvault.password", password, !state.busy) { password = it }
        SecretField(R.string.devvault_confirm, "devvault.confirm", confirmation, !state.busy) { confirmation = it }
        Notice(state)
        Action(R.string.devvault_create_action, !state.busy) {
            if (model.create(password, confirmation) != null) {
                password = ""
                confirmation = ""
            }
        }
    }
}

@Composable
private fun RecoveryKey(model: DevVaultViewModel, state: DevVaultUiState, key: String) {
    Form(R.string.devvault_recovery_title, R.string.devvault_recovery_body) {
        Text(
            key, style = MaterialTheme.typography.titleMedium, fontFamily = FontFamily.Monospace, color = DuoVaultColors.Accent,
            modifier = Modifier.fillMaxWidth().background(DuoVaultColors.Surface1, RoundedCornerShape(16.dp))
                .padding(16.dp).testTag("devvault.recovery.key"),
        )
        Notice(state)
        Action(R.string.devvault_recovery_done, !state.busy) { model.recoveryKeySaved() }
    }
}

@Composable
private fun UnlockForm(model: DevVaultViewModel, state: DevVaultUiState) {
    var secret by remember { mutableStateOf("") }
    var usesRecoveryKey by remember { mutableStateOf(false) }
    Form(R.string.devvault_unlock_title, R.string.devvault_unlock_body) {
        if (state.pending > 0) {
            Text(
                pluralStringResource(R.plurals.devvault_pending, state.pending, state.pending),
                style = MaterialTheme.typography.bodyLarge, color = DuoVaultColors.Text,
            )
        }
        SecretField(
            if (usesRecoveryKey) R.string.devvault_recovery_field else R.string.devvault_password,
            "devvault.password", secret, !state.busy,
        ) { secret = it }
        Notice(state)
        Action(R.string.devvault_unlock_action, !state.busy) {
            if (model.unlock(secret, usesRecoveryKey) != null) secret = ""
        }
        TextButton(
            onClick = { usesRecoveryKey = !usesRecoveryKey; secret = "" }, enabled = !state.busy,
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        ) {
            Text(
                stringResource(if (usesRecoveryKey) R.string.devvault_unlock_password else R.string.devvault_unlock_recovery),
                color = DuoVaultColors.Accent,
            )
        }
    }
}

@Composable
private fun ColumnScope.Photos(model: DevVaultViewModel, state: DevVaultUiState) {
    Notice(state, Modifier.padding(16.dp))
    if (state.photos.isEmpty()) {
        Column(
            verticalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterVertically),
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier.weight(1f).fillMaxWidth().padding(24.dp),
        ) {
            Text(
                stringResource(R.string.devvault_empty_title), style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold, color = DuoVaultColors.Text,
            )
            Text(
                stringResource(R.string.devvault_empty_body), style = MaterialTheme.typography.bodyLarge,
                color = DuoVaultColors.TextSecondary, textAlign = TextAlign.Center,
            )
        }
    } else {
        LazyVerticalGrid(
            columns = GridCells.Fixed(3), horizontalArrangement = Arrangement.spacedBy(2.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp), modifier = Modifier.weight(1f).fillMaxWidth(),
        ) {
            item(span = { GridItemSpan(maxLineSpan) }) {
                state.scan?.let { ScanSummary(it, state.unreadableAtOpen) }
            }
            items(state.photos, key = { it.id }) { photo -> Tile(model, state, photo) }
        }
    }
    val canAdd = !state.busy && !state.readOnly
    Column(modifier = Modifier.fillMaxWidth().background(DuoVaultColors.Surface1).padding(16.dp)) {
        Action(R.string.devvault_add, canAdd, model::pick)
        TextButton(
            onClick = { model.addSample() }, enabled = canAdd, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        ) { Text(stringResource(R.string.devvault_sample), color = DuoVaultColors.Accent) }
    }
}

@Composable
private fun ScanSummary(scan: ScanProgress, unreadableAtOpen: Boolean) {
    Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp).testTag("devvault.scan")) {
        Text(
            stringResource(
                if (scan.checking) R.string.devvault_checking else R.string.devvault_checked,
                scan.checked.toInt(), scan.total.toInt(),
            ),
            style = MaterialTheme.typography.bodyMedium, color = DuoVaultColors.TextSecondary,
        )
        if (scan.checking && unreadableAtOpen && scan.damaged + scan.missing == 0uL) {
            Text(stringResource(R.string.devvault_scan_open), color = DuoVaultColors.Warning)
        }
        for ((count, label) in listOf(
            scan.damaged to R.plurals.devvault_scan_damaged,
            scan.missing to R.plurals.devvault_scan_missing,
            scan.unavailable to R.plurals.devvault_scan_unavailable,
        )) {
            if (count > 0uL) {
                Text(
                    pluralStringResource(label, count.toInt(), count.toInt()),
                    style = MaterialTheme.typography.bodyMedium, color = DuoVaultColors.Warning,
                )
            }
        }
    }
}

@Composable
private fun Tile(model: DevVaultViewModel, state: DevVaultUiState, photo: Photo) {
    Box(
        modifier = Modifier.aspectRatio(1f).background(DuoVaultColors.Surface2).testTag("devvault.photo")
            .semantics { contentDescription = photo.name }
            .clickable(role = Role.Button) { model.view(photo) },
    ) {
        state.thumbnails[photo.id]?.let {
            Image(it, contentDescription = null, contentScale = ContentScale.Crop, modifier = Modifier.fillMaxSize())
        }
    }
}

@Composable
private fun ColumnScope.Viewer(model: DevVaultViewModel, state: DevVaultUiState, viewed: DevVaultViewed) {
    var confirmsRemoval by remember { mutableStateOf(false) }
    Row(modifier = Modifier.fillMaxWidth().padding(8.dp)) {
        TextButton(onClick = model::closeViewer, modifier = Modifier.heightIn(min = 48.dp)) {
            Text(stringResource(R.string.common_back), color = DuoVaultColors.Accent)
        }
        Spacer(Modifier.weight(1f))
        TextButton(
            onClick = { confirmsRemoval = true }, enabled = !state.busy && !state.readOnly,
            modifier = Modifier.heightIn(min = 48.dp),
        ) { Text(stringResource(R.string.devvault_remove), color = DuoVaultColors.Danger) }
    }
    Box(contentAlignment = Alignment.Center, modifier = Modifier.weight(1f).fillMaxWidth().padding(16.dp)) {
        if (viewed.image != null) {
            Image(
                viewed.image, contentDescription = viewed.photo.name, contentScale = ContentScale.Fit,
                modifier = Modifier.fillMaxSize().testTag("devvault.viewer.image"),
            )
        } else {
            Working()
        }
    }
    val size = Formatter.formatShortFileSize(LocalContext.current, viewed.photo.byteCount.toLong())
    Notice(state, Modifier.padding(16.dp))
    Text(
        stringResource(R.string.devvault_viewer_detail, viewed.photo.name, size), textAlign = TextAlign.Center,
        style = MaterialTheme.typography.bodyMedium, color = DuoVaultColors.TextSecondary,
        modifier = Modifier.fillMaxWidth().padding(16.dp),
    )
    if (confirmsRemoval) {
        AlertDialog(
            onDismissRequest = { confirmsRemoval = false },
            title = { Text(stringResource(R.string.devvault_remove_title)) },
            confirmButton = {
                TextButton(onClick = { confirmsRemoval = false; model.remove(viewed.photo) }) {
                    Text(stringResource(R.string.devvault_remove), color = DuoVaultColors.Danger)
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmsRemoval = false }) {
                    Text(stringResource(R.string.common_back), color = DuoVaultColors.Accent)
                }
            },
        )
    }
}
