package com.duovault.app

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity

/** All variants protect the whole window, before composing any content. */
abstract class SecureWindowActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }
}
