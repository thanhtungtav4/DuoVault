package com.duovault.app.feature.journey

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.*
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.duovault.app.ui.theme.DuoVaultColors as P
import kotlin.math.cos
import kotlin.math.sin

@Composable
internal fun Dial(mark: String, progress: Float? = null) {
    Box(Modifier.fillMaxWidth().padding(vertical = 16.dp), contentAlignment = Alignment.Center) {
        Canvas(Modifier.size(168.dp)) {
            val r = size.width / 2
            drawCircle(Brush.radialGradient(listOf(P.Accent.copy(.18f), P.Background), radius = r))
            repeat(60) {
                val angle = it * Math.PI / 30
                val unit = Offset(cos(angle).toFloat(), sin(angle).toFloat())
                drawLine(if (it % 5 == 0) P.Accent else P.Text.copy(.3f),
                    center + unit * r * (if (it % 5 == 0) .84f else .92f), center + unit * r, 2f)
            }
            drawCircle(P.Surface2, r * .74f)
            drawCircle(P.Accent.copy(.3f), r * .74f, style = Stroke(1.dp.toPx()))
            if (progress != null) drawArc(P.Accent, -90f, 360f * progress, false,
                style = Stroke(5.dp.toPx(), cap = StrokeCap.Round))
        }
        Text(mark, color = P.Accent, fontSize = 26.sp, fontWeight = FontWeight.Bold)
    }
}

@Composable
internal fun Landscape(video: Boolean, modifier: Modifier) {
    Canvas(modifier) {
        val w = size.width
        val h = size.height
        val sky = if (video) P.Accent else P.Warning
        drawRect(Brush.verticalGradient(listOf(if (video) Color(0xFF244355) else Color(0xFF88565E), sky, P.Surface2)))
        drawCircle(P.Text.copy(.92f), size.minDimension * .1f, Offset(.65f*w, .32f*h))
        repeat(4) { i ->
            val y = (.46f + i * .12f) * h
            val d = h * (if (video) .09f else .24f) * (if (i % 2 == 0) 1 else -1)
            drawPath(Path().apply {
                moveTo(0f, y)
                cubicTo(.36f*w, y-d, .56f*w, y+d, w, y-d*.5f)
                lineTo(w,h)
                lineTo(0f,h)
                close()
            }, if (video) Color(0xFF103342).copy(.52f) else P.Background.copy(.42f))
        }
    }
}
