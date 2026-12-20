package com.duovault.app.feature.shared

import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.res.stringResource
import com.duovault.app.R
import java.text.NumberFormat
import java.util.Locale

/**
 * Định dạng số byte theo locale của app (ngôn ngữ đang hiển thị trong app,
 * kể cả ngôn ngữ riêng từng app), không theo locale mặc định của máy:
 * vi: 5.368.709.120; en: 5,368,709,120.
 */
object ByteFormatting {
    private const val BYTES_PER_GIB: Double = 1_073_741_824.0

    /** "5 GiB (5.368.709.120 byte)" theo chuỗi địa phương hóa quota_bytes_format. */
    @Composable
    fun gibibytesWithBytes(bytes: Long): String {
        val locale = appLocale()
        return stringResource(
            R.string.quota_bytes_format,
            gibibytesNumber(bytes, locale),
            grouped(bytes, locale),
        )
    }

    /** "1,25 GiB" theo chuỗi địa phương hóa quota_gib_format. */
    @Composable
    fun gibibytes(bytes: Long): String = stringResource(
        R.string.quota_gib_format,
        gibibytesNumber(bytes, appLocale()),
    )

    /** Locale mà tài nguyên chuỗi của app đang dùng. */
    @Composable
    private fun appLocale(): Locale = LocalConfiguration.current.locales[0]

    internal fun gibibytesNumber(bytes: Long, locale: Locale): String {
        val formatter = NumberFormat.getNumberInstance(locale).apply {
            minimumFractionDigits = 0
            maximumFractionDigits = 2
        }
        return formatter.format(bytes / BYTES_PER_GIB)
    }

    internal fun grouped(bytes: Long, locale: Locale): String {
        val formatter = NumberFormat.getNumberInstance(locale).apply {
            maximumFractionDigits = 0
        }
        return formatter.format(bytes)
    }
}
