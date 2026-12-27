package com.duovault.app.feature.devlogin

import android.os.SystemClock
import androidx.annotation.MainThread
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import java.util.UUID
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

internal enum class DevOtpPhase { CLOSED, EMAIL, CODE, SESSION }
internal enum class DevOtpNotice { ACCEPTED, INVALID_INPUT, DENIED, UNAVAILABLE, LOGGED_OUT, SESSION_UNAVAILABLE }

/** No email, OTP, request reference or bearer token in the UI state. */
internal data class DevOtpUiState(
    val phase: DevOtpPhase = DevOtpPhase.CLOSED,
    val notice: DevOtpNotice? = null,
    val busy: Boolean = false,
    val expiresAt: Long? = null,
    val serverTime: Long? = null,
)

/** Main-thread confined. Separate from vault ShellViewModel and any persisted state. */
internal class DevOtpViewModel(
    private val client: DevOtpClient = devOtpClient(),
    private val uptimeMillis: () -> Long = SystemClock::elapsedRealtime,
    private val available: () -> Boolean = ::devOtpEmulatorAvailable,
    private val injectedScope: CoroutineScope? = null,
) : ViewModel() {
    private val _state = MutableStateFlow(DevOtpUiState())
    val state: StateFlow<DevOtpUiState> = _state.asStateFlow()
    private val installationId = UUID.randomUUID()
    private var generation = UUID.randomUUID()
    private var operation: Job? = null
    private var reference: DevOtpReference? = null
    private var token: DevOtpToken? = null
    private var email = ""
    private var resendDeadline = 0L

    @MainThread fun canOpen() = available()
    @MainThread fun resendSecondsRemaining(): Long = ((resendDeadline - uptimeMillis()).coerceAtLeast(0) + 999) / 1000

    @MainThread fun open() {
        if (_state.value.phase != DevOtpPhase.CLOSED || !available()) return
        clear()
        _state.value = DevOtpUiState(phase = DevOtpPhase.EMAIL)
    }

    /** Local forget only. Server logout is acknowledged only after HTTP 204. */
    @MainThread fun close() { clear(); _state.value = DevOtpUiState() }

    @MainThread fun request(address: String): Job? {
        if (_state.value.phase != DevOtpPhase.EMAIL || _state.value.busy || resendSecondsRemaining() > 0) return null
        val trimmed = address.trim()
        if (!acceptsDevOtpEmail(trimmed)) {
            _state.value = _state.value.copy(notice = DevOtpNotice.INVALID_INPUT)
            return null
        }
        email = trimmed
        return issue()
    }

    @MainThread fun resend(): Job? {
        if (_state.value.phase != DevOtpPhase.CODE || _state.value.busy || resendSecondsRemaining() > 0) return null
        return issue()
    }

    private fun issue(): Job {
        val address = email
        resendDeadline = uptimeMillis() + 60_000
        return start({ client.request(address, installationId) }) { reply ->
            reference = reply.reference
            resendDeadline = uptimeMillis() + reply.resendAfterSeconds * 1000
            _state.value = DevOtpUiState(phase = DevOtpPhase.CODE, notice = DevOtpNotice.ACCEPTED)
        }
    }

    @MainThread fun verify(code: String): Job? {
        val ref = reference ?: return null
        if (_state.value.phase != DevOtpPhase.CODE || _state.value.busy) return null
        return start({ client.verify(ref, code, installationId) }) { session ->
            reference = null
            email = ""
            token = session.token
            _state.value = DevOtpUiState(phase = DevOtpPhase.SESSION, expiresAt = session.expiresAt)
        }
    }

    @MainThread fun refreshStatus(): Job? {
        val bearer = token ?: return null
        if (_state.value.phase != DevOtpPhase.SESSION || _state.value.busy) return null
        return start({ client.status(bearer) }, denied = ::forgetUnavailable) { response ->
            _state.value = _state.value.copy(expiresAt = response.expiresAt, serverTime = response.serverTime)
        }
    }

    @MainThread fun logout(): Job? {
        val bearer = token ?: return null
        if (_state.value.phase != DevOtpPhase.SESSION || _state.value.busy) return null
        return start({ client.logout(bearer) }, denied = ::forgetUnavailable) {
            clear()
            _state.value = DevOtpUiState(phase = DevOtpPhase.EMAIL, notice = DevOtpNotice.LOGGED_OUT)
        }
    }

    private fun forgetUnavailable() {
        clear()
        _state.value = DevOtpUiState(phase = DevOtpPhase.EMAIL, notice = DevOtpNotice.SESSION_UNAVAILABLE)
    }

    private fun clear() {
        generation = UUID.randomUUID()
        operation?.cancel()
        operation = null
        reference = null
        token = null
        email = ""
        resendDeadline = 0
    }

    private fun <T> start(action: suspend () -> T, denied: (() -> Unit)? = null, apply: (T) -> Unit): Job {
        val ticket = UUID.randomUUID()
        generation = ticket
        _state.value = _state.value.copy(busy = true, notice = null)
        val job = (injectedScope ?: viewModelScope).launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                val result = action()
                ensureActive()
                if (ticket != generation) return@launch
                operation = null
                _state.value = _state.value.copy(busy = false)
                apply(result)
            } catch (cancelled: CancellationException) {
                if (ticket == generation) { operation = null; _state.value = _state.value.copy(busy = false, notice = DevOtpNotice.UNAVAILABLE) }
                throw cancelled
            } catch (error: Exception) {
                if (ticket != generation) return@launch
                operation = null
                _state.value = _state.value.copy(busy = false)
                when ((error as? DevOtpException)?.error) {
                    DevOtpError.INVALID_INPUT -> _state.value = _state.value.copy(notice = DevOtpNotice.INVALID_INPUT)
                    DevOtpError.DENIED -> if (denied != null) denied() else { _state.value = _state.value.copy(notice = DevOtpNotice.DENIED) }
                    else -> _state.value = _state.value.copy(notice = DevOtpNotice.UNAVAILABLE)
                }
            }
        }
        if (ticket == generation && job.isActive) operation = job
        return job
    }

    override fun onCleared() { close(); super.onCleared() }
}
