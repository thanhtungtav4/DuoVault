package com.duovault.app.feature.home

import androidx.lifecycle.ViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Trạng thái màn hình chính. Tạm thời chỉ mô phỏng khóa/mở; két thật thuộc mốc M1. */
class HomeViewModel : ViewModel() {
    enum class State { LOCKED, UNLOCKED }

    private val _state = MutableStateFlow(State.LOCKED)
    val state: StateFlow<State> = _state.asStateFlow()

    fun toggleLock() {
        _state.value = if (_state.value == State.LOCKED) State.UNLOCKED else State.LOCKED
    }
}
