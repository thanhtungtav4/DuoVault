package com.duovault.app

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import com.duovault.app.feature.devlogin.DevOtpViewModel
import com.duovault.app.feature.shell.ShellScreen
import com.duovault.app.feature.shell.ShellViewModel
import com.duovault.app.ui.theme.DuoVaultTheme

class MainActivity : SecureWindowActivity() {
    private val shellModel: ShellViewModel by viewModels()
    private val otpModel: DevOtpViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            DuoVaultTheme {
                ShellScreen(shellModel, otpModel)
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
        super.onPause()
    }

    override fun onStop() {
        shellModel.onActivityStopped(isChangingConfigurations)
        super.onStop()
    }
}
