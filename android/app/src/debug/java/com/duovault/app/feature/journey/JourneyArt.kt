package com.duovault.app.feature.journey

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.*
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.*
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
            if (mark == "◇") {
                val u = r / 10
                drawArc(P.Accent, 180f, 180f, false, center - Offset(u, 2*u), Size(2*u, 2*u), style = Stroke(u*.2f))
                drawRoundRect(P.Accent, center - Offset(1.6f*u, .8f*u), Size(3.2f*u, 2.3f*u),
                    CornerRadius(.4f*u), style = Stroke(u*.2f))
            }
            if (progress != null) drawArc(P.Accent, -90f, 360f * progress, false,
                style = Stroke(5.dp.toPx(), cap = StrokeCap.Round))
        }
        if (mark != "◇") Text(mark, color = P.Accent, fontSize = 26.sp, fontWeight = FontWeight.Bold)
    }
}

@Composable
internal fun Landscape(video: Boolean, modifier: Modifier, variant: Int = 0) {
    Canvas(modifier) {
        val w = size.width
        val h = size.height
        val sky = listOf(P.Warning, Color(0xFF9BC4BE), Color(0xFFB5A4CE), Color(0xFFE3C385),
            Color(0xFF85ACCC), Color(0xFFCE9187), Color(0xFFA9C48E), Color(0xFFBBA18A), Color(0xFFA2B3C5))[variant % 9]
        val drift = (variant % 4) * .075f
        drawRect(Brush.verticalGradient(listOf(if (video) Color(0xFF244355) else Color(0xFF88565E), sky, P.Surface2)))
        drawCircle(P.Text.copy(.92f), size.minDimension * .1f, Offset((.65f - drift)*w, (.32f + drift)*h))
        repeat(4) { i ->
            val y = (.43f + i * .12f + drift) * h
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

@Composable
internal fun ArtIcon(id: Int, tint: Color = P.Accent, modifier: Modifier = Modifier.size(24.dp), label: String? = null) {
    androidx.compose.material3.Icon(androidx.compose.ui.res.painterResource(id), label, modifier, tint)
}
