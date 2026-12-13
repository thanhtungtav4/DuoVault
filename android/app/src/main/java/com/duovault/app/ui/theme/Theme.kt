package com.duovault.app.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

/** Token màu lấy từ mockup v2 (design/tools/build_mockup.py, coding-standards §7). */
object DuoVaultColors {
    val Background = Color(0xFF0B0C0E)
    val Surface1 = Color(0xFF141619)
    val Surface2 = Color(0xFF1B1E22)
    val Surface3 = Color(0xFF24282D)
    val Text = Color(0xFFF3F2EE)
    val TextSecondary = Text.copy(alpha = 0.72f)
    val TextTertiary = Text.copy(alpha = 0.56f)
    val Accent = Color(0xFF6ADBBE)
    val OnAccent = Color(0xFF05261E)
    val Warning = Color(0xFFE5B970)

    /** Chỉ dùng cho sự cố bảo mật. */
    val Danger = Color(0xFFFF7A6B)
}

private val colorScheme = darkColorScheme(
    primary = DuoVaultColors.Accent,
    onPrimary = DuoVaultColors.OnAccent,
    background = DuoVaultColors.Background,
    onBackground = DuoVaultColors.Text,
    surface = DuoVaultColors.Surface1,
    onSurface = DuoVaultColors.Text,
    error = DuoVaultColors.Danger,
)

@Composable
fun DuoVaultTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = colorScheme, content = content)
}
