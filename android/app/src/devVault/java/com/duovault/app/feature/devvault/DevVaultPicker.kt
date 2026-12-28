package com.duovault.app.feature.devvault

import android.content.ContentResolver
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts.PickMultipleVisualMedia
import androidx.activity.result.contract.ActivityResultContracts.PickVisualMedia
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.platform.LocalContext
import java.io.ByteArrayOutputStream
import java.io.IOException

private const val MAX_PICKED = 20

/** Khớp với trần của lõi; đọc dư một byte để lõi thấy ảnh quá lớn và từ chối. */
private const val MAX_PHOTO_BYTES = 64 * 1024 * 1024

/**
 * Nơi nhận ảnh từ bộ chọn của hệ thống. Phải nằm ngoài màn hình két: két khóa và màn
 * hình đó biến mất ngay khi bộ chọn che app.
 */
@Composable
internal fun DevVaultPicker(model: DevVaultViewModel) {
    val resolver = LocalContext.current.contentResolver
    val launcher = rememberLauncherForActivityResult(PickMultipleVisualMedia(MAX_PICKED)) { uris ->
        // Bộ chọn dự phòng trên máy cũ không giới hạn số ảnh.
        val chosen = uris.take(MAX_PICKED)
        model.picked(DevVaultImport(chosen.size) { read(resolver, chosen[it]) })
    }
    LaunchedEffect(model, launcher) {
        model.pickRequests.collect { launcher.launch(PickVisualMediaRequest(PickVisualMedia.ImageOnly)) }
    }
}

private fun read(resolver: ContentResolver, uri: Uri): ByteArray? = try {
    resolver.openInputStream(uri)?.use { input ->
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(64 * 1024)
        while (output.size() <= MAX_PHOTO_BYTES) {
            val count = input.read(buffer)
            if (count < 0) break
            output.write(buffer, 0, count)
        }
        output.toByteArray()
    }
} catch (_: IOException) {
    null
}
