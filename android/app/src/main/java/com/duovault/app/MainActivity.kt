package com.duovault.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import com.duovault.app.feature.shell.ShellScreen
import com.duovault.app.ui.theme.DuoVaultTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            DuoVaultTheme {
                ShellScreen()
            }
        }
    }
}
