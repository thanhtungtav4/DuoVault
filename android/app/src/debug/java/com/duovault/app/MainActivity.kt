package com.duovault.app

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import com.duovault.app.feature.devlogin.DevOtpViewModel
import com.duovault.app.feature.devvault.DevVaultViewModel
import com.duovault.app.feature.devvault.devVaultFactory
import com.duovault.app.feature.shell.ShellScreen
import com.duovault.app.feature.shell.ShellViewModel
import com.duovault.app.ui.theme.DuoVaultTheme

class MainActivity : SecureWindowActivity() {
    private val shellModel: ShellViewModel by viewModels()
    private val otpModel: DevOtpViewModel by viewModels()
    private val devVaultModel: DevVaultViewModel by viewModels { devVaultFactory }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            DuoVaultTheme {
                ShellScreen(shellModel, otpModel, devVaultModel)
            }
        }
    }

    override fun onResume() {
        super.onResume()
        shellModel.onActivityResumed()
    }

    override fun onPause() {
        shellModel.onActivityPaused()
        otpModel.close()
        // Ngay khi mất tiêu điểm: app khác có thể che một phần mà không gọi onStop.
        // Xoay máy không phải rời màn hình; khóa khôi phục chỉ hiện một lần nên phải giữ.
        if (!isChangingConfigurations) devVaultModel.close()
        super.onPause()
    }

    override fun onStop() {
        shellModel.onActivityStopped(isChangingConfigurations)
        super.onStop()
    }
}
