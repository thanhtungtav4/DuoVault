package com.duovault.app.feature.devlogin

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.duovault.app.R
import com.duovault.app.ui.theme.DuoVaultColors
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.delay

/** Debug emulator screen, no access to the shell model or a vault unlock callback. */
@Composable
internal fun DevOtpScreen(model: DevOtpViewModel) {
    val state by model.state.collectAsState()
    // These are not saved across recreation. Close/pause unmounts the screen.
    var email by remember { mutableStateOf("") }
    var code by remember { mutableStateOf("") }
    var wait by remember { mutableLongStateOf(model.resendSecondsRemaining()) }
    LaunchedEffect(state.phase, state.busy) {
        if (state.phase != DevOtpPhase.EMAIL) email = ""
        if (state.phase != DevOtpPhase.CODE) code = ""
        while (true) {
            wait = model.resendSecondsRemaining()
            delay(1000)
        }
    }
    BackHandler { email = ""; code = ""; model.close() }
    Column(
        verticalArrangement = Arrangement.spacedBy(12.dp),
        modifier = Modifier.fillMaxSize().background(DuoVaultColors.Background)
            .safeDrawingPadding().imePadding().verticalScroll(rememberScrollState()).padding(24.dp),
    ) {
        TextButton(onClick = { email = ""; code = ""; model.close() }, modifier = Modifier.heightIn(min = 48.dp)) {
            Text(stringResource(R.string.dev_otp_close), color = DuoVaultColors.Accent)
        }
        Text(stringResource(R.string.dev_otp_title), style = MaterialTheme.typography.headlineSmall,
            color = DuoVaultColors.Text, modifier = Modifier.semantics { heading() })
        Text(stringResource(R.string.dev_otp_note), color = DuoVaultColors.TextSecondary)
        when (state.phase) {
            DevOtpPhase.CLOSED -> Unit
            DevOtpPhase.EMAIL -> {
                OutlinedTextField(value = email, onValueChange = { email = it },
                    label = { Text(stringResource(R.string.dev_otp_email)) }, singleLine = true,
                    enabled = !state.busy, modifier = Modifier.fillMaxWidth(),
                    keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, keyboardType = KeyboardType.Email))
                OtpButton(R.string.dev_otp_request, !state.busy && wait == 0L) { model.request(email) }
                if (wait > 0) Text(stringResource(R.string.dev_otp_wait, wait), color = DuoVaultColors.TextSecondary)
            }
            DevOtpPhase.CODE -> {
                Text(stringResource(R.string.dev_otp_generic), color = DuoVaultColors.TextSecondary)
                OutlinedTextField(value = code, onValueChange = { code = if (it.length <= 32) it else "" },
                    label = { Text(stringResource(R.string.dev_otp_code)) }, singleLine = true,
                    enabled = !state.busy, modifier = Modifier.fillMaxWidth(),
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword))
                OtpButton(R.string.dev_otp_verify, !state.busy) { val submitted = code; code = ""; model.verify(submitted) }
                OtpButton(R.string.dev_otp_resend, !state.busy && wait == 0L) { code = ""; model.resend() }
                if (wait > 0) Text(stringResource(R.string.dev_otp_wait, wait), color = DuoVaultColors.TextSecondary)
            }
            DevOtpPhase.SESSION -> {
                Text(stringResource(R.string.dev_otp_session), style = MaterialTheme.typography.titleMedium, color = DuoVaultColors.Accent)
                Text(stringResource(R.string.dev_otp_locked), color = DuoVaultColors.TextSecondary)
                state.expiresAt?.let { Text(stringResource(R.string.dev_otp_expires, formatServerTime(it)), color = DuoVaultColors.Text) }
                state.serverTime?.let { Text(stringResource(R.string.dev_otp_checked, formatServerTime(it)), color = DuoVaultColors.TextSecondary) }
                OtpButton(R.string.dev_otp_status, !state.busy) { model.refreshStatus() }
                OtpButton(R.string.dev_otp_logout, !state.busy) { model.logout() }
            }
        }
        if (state.busy) {
            CircularProgressIndicator()
            Text(stringResource(R.string.dev_otp_working), color = DuoVaultColors.TextSecondary)
        }
        state.notice?.takeUnless { it == DevOtpNotice.ACCEPTED }?.let { notice ->
            Text(stringResource(noticeRes(notice)), color = DuoVaultColors.TextSecondary)
        }
    }
}

@Composable
private fun OtpButton(title: Int, enabled: Boolean, action: () -> Unit) {
    Button(onClick = action, enabled = enabled, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        colors = ButtonDefaults.buttonColors(containerColor = DuoVaultColors.Accent, contentColor = DuoVaultColors.OnAccent)) {
        Text(stringResource(title), style = MaterialTheme.typography.bodyLarge)
    }
}

private fun formatServerTime(seconds: Long): String = DateFormat.getDateTimeInstance().format(Date(seconds * 1000))

private fun noticeRes(notice: DevOtpNotice): Int = when (notice) {
    DevOtpNotice.ACCEPTED -> R.string.dev_otp_generic
    DevOtpNotice.INVALID_INPUT -> R.string.dev_otp_invalid
    DevOtpNotice.DENIED -> R.string.dev_otp_denied
    DevOtpNotice.UNAVAILABLE -> R.string.dev_otp_unavailable
    DevOtpNotice.LOGGED_OUT -> R.string.dev_otp_loggedout
    DevOtpNotice.SESSION_UNAVAILABLE -> R.string.dev_otp_sessionunavailable
}
