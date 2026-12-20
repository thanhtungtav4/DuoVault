package com.duovault.app.feature.shared

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build

/**
 * Phiên bản ứng dụng đọc từ package đã cài (versionName trong
 * build.gradle.kts), không hardcode trong dữ liệu mẫu và không thêm thư viện.
 * Trả null khi package không khai báo versionName để UI hiện "chưa rõ"
 * thay vì bịa một số phiên bản.
 */
object AppVersion {
    @Suppress("DEPRECATION")
    fun packageVersionName(context: Context): String? {
        val packageManager = context.packageManager
        val packageInfo = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getPackageInfo(
                    context.packageName,
                    PackageManager.PackageInfoFlags.of(0),
                )
            } else {
                // API 29–32 chưa có PackageInfoFlags.
                packageManager.getPackageInfo(context.packageName, 0)
            }
        } catch (_: PackageManager.NameNotFoundException) {
            return null
        }
        return resolve(packageInfo.versionName)
    }

    /** Chuẩn hóa versionName thô của package: rỗng/toàn khoảng trắng coi như chưa rõ. */
    internal fun resolve(rawVersionName: String?): String? =
        rawVersionName?.trim()?.takeIf { it.isNotEmpty() }
}
