package com.duovault.app.feature.journey

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.height
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.duovault.app.ui.theme.DuoVaultColors as Palette

@Composable
internal fun JourneyScreen(lock: () -> Unit) {
    val context = LocalContext.current
    var journey by remember {
        mutableStateOf(Journey(context.assets.open("Journey.tsv").bufferedReader().use { it.readText() }))
    }
    var preview by remember { mutableStateOf(0) }
    BackHandler {
        when {
            preview != 0 -> preview = 0
            journey.canReturn -> journey = journey.back()
            else -> lock()
        }
    }
    Column(Modifier.fillMaxSize().background(Palette.Background).safeDrawingPadding()) {
        Row(Modifier.padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Action("Dữ liệu mẫu", Modifier.weight(1f), color = Palette.Warning) { preview = (preview + 1) % 4 }
            Action("Khóa", Modifier.weight(1f), color = Palette.Accent, click = lock)
        }
        key(journey.route) {
            Column(
                Modifier.verticalScroll(rememberScrollState()).padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text("DUETVAULT", color = Palette.Accent, style = MaterialTheme.typography.labelLarge)
                val page = journey.page
                Text(page?.title ?: "Không có dữ liệu", color = Palette.Text,
                    style = MaterialTheme.typography.headlineLarge, fontWeight = FontWeight.Bold,
                    modifier = Modifier.semantics { heading() }.testTag("demo." + journey.route))
                if (preview == 0 && page != null) {
                    if (journey.route in listOf("photo", "video", "playing", "spacePhoto", "spaceVideo", "guestPhoto", "guestVideo", "auxPhoto", "auxVideo")) {
                        val sky = if (journey.route == "photo" || journey.route == "spacePhoto" || journey.route == "guestPhoto" || journey.route == "auxPhoto") Palette.Warning else Palette.Accent
                        Canvas(Modifier.fillMaxWidth().height(240.dp).clip(RoundedCornerShape(20.dp))) {
                            drawRect(Brush.linearGradient(listOf(Palette.Surface3, sky)))
                            drawCircle(Palette.Text, 27.dp.toPx(), center + Offset(-52.dp.toPx(), -36.dp.toPx()))
                            drawOval(Palette.Surface1.copy(alpha = 0.65f), Offset(60.dp.toPx(), 110.dp.toPx()), size)
                            drawOval(Palette.Surface2, Offset(-60.dp.toPx(), 140.dp.toPx()), size)
                        }
                    }
                    Column(
                        Modifier.fillMaxWidth().padding(bottom = 12.dp)
                            .background(Brush.linearGradient(listOf(Palette.Surface2, Palette.Surface1)),
                                RoundedCornerShape(20.dp)).padding(20.dp),
                        verticalArrangement = Arrangement.spacedBy(14.dp),
                    ) {
                        journey.paragraphs.forEachIndexed { index, part ->
                            if (index > 0) androidx.compose.material3.HorizontalDivider(color = Palette.Surface3)
                            Text(part, color = if (index == 0) Palette.Text else Palette.TextSecondary,
                                style = MaterialTheme.typography.bodyLarge,
                                fontWeight = if (index == 0) FontWeight.SemiBold else FontWeight.Normal)
                        }
                        if (journey.route.startsWith("import")) {
                            androidx.compose.material3.LinearProgressIndicator(progress = { 0.66f },
                                modifier = Modifier.fillMaxWidth(), color = Palette.Accent)
                        }
                    }
                    journey.choices.forEachIndexed { index, choice ->
                        Action(choice.label, Modifier.testTag("go." + choice.target), primary = index == 0) { journey = journey.select(choice) }
                    }
                } else {
                    if (preview == 2) CircularProgressIndicator()
                    Text(listOf("Thiếu dữ liệu", "Chưa có nội dung", "Đang tải…", "Không thể tải dữ liệu")[preview],
                        color = Palette.Text)
                    Action("Thử lại", primary = true) { preview = 0 }
                }
                if (journey.canReturn) Action("Quay lại") { preview = 0; journey = journey.back() }
            }
        }
    }
}

@Composable
private fun Action(
    label: String,
    modifier: Modifier = Modifier,
    primary: Boolean = false,
    color: androidx.compose.ui.graphics.Color = if (primary) Palette.OnAccent else Palette.Text,
    click: () -> Unit,
) {
    Text(label, color = color, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold,
        modifier = modifier.fillMaxWidth().heightIn(min = 52.dp)
            .background(if (primary) Palette.Accent else Palette.Surface2, RoundedCornerShape(16.dp))
            .clickable(role = Role.Button, onClick = click).padding(14.dp))
}
