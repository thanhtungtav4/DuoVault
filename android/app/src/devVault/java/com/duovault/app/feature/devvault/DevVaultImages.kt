package com.duovault.app.feature.devvault

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.ImageDecoder
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Shader
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import kotlin.math.max
import uniffi.duovault_vault_dev.NewPhoto

/** Đổi ảnh thành thứ két nhận được, hoàn toàn trong bộ nhớ. */
internal interface DevVaultImages {
    /** `null` khi không phải ảnh đọc được. */
    fun prepare(content: ByteArray, name: String): NewPhoto?
    fun decode(content: ByteArray, maxPixels: Int): ImageBitmap?

    /** Ảnh giả vẽ ngay trên máy, để thử mà không cần thư viện ảnh. */
    fun sample(number: Int): ByteArray
}

internal object AndroidDevVaultImages : DevVaultImages {
    override fun prepare(content: ByteArray, name: String): NewPhoto? {
        val small = downsample(content, DevVaultViewModel.THUMBNAIL_PIXELS) ?: return null
        return NewPhoto(name, content, small.jpeg(80))
    }

    override fun decode(content: ByteArray, maxPixels: Int): ImageBitmap? =
        downsample(content, maxPixels)?.asImageBitmap()

    /** Giải nén thẳng ra cỡ cần hiện: ảnh 48 MP bung đủ cỡ sẽ tốn gần 200 MB. */
    private fun downsample(content: ByteArray, maxPixels: Int): Bitmap? = try {
        ImageDecoder.decodeBitmap(ImageDecoder.createSource(ByteBuffer.wrap(content))) { decoder, info, _ ->
            decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
            val longest = max(info.size.width, info.size.height)
            if (longest > maxPixels) {
                fun scaled(side: Int) = max(1, (side.toLong() * maxPixels / longest).toInt())
                decoder.setTargetSize(scaled(info.size.width), scaled(info.size.height))
            }
        }
    } catch (_: IOException) {
        null
    }

    override fun sample(number: Int): ByteArray {
        val bitmap = Bitmap.createBitmap(1_200, 1_600, Bitmap.Config.ARGB_8888)
        val hue = (number * 37 % 100) * 3.6f
        val paint = Paint(Paint.ANTI_ALIAS_FLAG)
        paint.shader = LinearGradient(
            0f, 0f, 1_200f, 1_600f,
            Color.HSVToColor(floatArrayOf(hue, 0.55f, 0.85f)),
            Color.HSVToColor(floatArrayOf((hue + 43f) % 360f, 0.7f, 0.35f)),
            Shader.TileMode.CLAMP,
        )
        val canvas = Canvas(bitmap)
        canvas.drawPaint(paint)
        paint.shader = null
        paint.color = Color.argb(217, 255, 255, 255)
        canvas.drawOval(760f, 240f, 980f, 460f, paint)
        return bitmap.jpeg(90)
    }

    private fun Bitmap.jpeg(quality: Int): ByteArray =
        ByteArrayOutputStream().also { compress(Bitmap.CompressFormat.JPEG, quality, it) }.toByteArray()
}
