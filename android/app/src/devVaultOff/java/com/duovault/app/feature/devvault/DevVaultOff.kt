package com.duovault.app.feature.devvault

import androidx.compose.runtime.Composable
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

// Thế chỗ két thử khi không bật -PduetvaultDevVault=true: khung app vẫn biên dịch
// mà không cần Rust, NDK hay JNA. Các tên ở đây phải khớp với src/devVault.

internal class DevVaultViewModel : ViewModel() {
    val isVisible: StateFlow<Boolean> = MutableStateFlow(false)
    fun canOpen() = false
    fun open() = Unit
    fun close() = Unit
}

internal val devVaultFactory: ViewModelProvider.Factory = viewModelFactory { initializer { DevVaultViewModel() } }

@Composable internal fun DevVaultPicker(@Suppress("UNUSED_PARAMETER") model: DevVaultViewModel) = Unit

@Composable internal fun DevVaultScreen(@Suppress("UNUSED_PARAMETER") model: DevVaultViewModel) = Unit
