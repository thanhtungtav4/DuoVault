package com.duovault.app

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import com.duovault.app.feature.shell.ShellScreen
import com.duovault.app.feature.shell.ShellViewModel
import com.duovault.app.ui.theme.DuoVaultTheme

class MainActivity : ComponentActivity() {
    private val shellModel: ShellViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // FR-09, FR-10: đặt cho cả cửa sổ và trước khi vẽ. Mọi màn dùng chung một Activity,
        // bật/tắt theo từng màn sẽ có khoảng hở lúc chuyển màn hoặc lúc hệ thống chụp ảnh Recents.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setContent {
            DuoVaultTheme {
                ShellScreen(shellModel)
            }
        }
    }

    override fun onStop() {
        shellModel.onActivityStopped(isChangingConfigurations)
        super.onStop()
    }
}
