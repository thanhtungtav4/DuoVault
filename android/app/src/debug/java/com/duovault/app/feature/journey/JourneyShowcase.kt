package com.duovault.app.feature.journey

import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import com.duovault.app.R
import com.duovault.app.ui.theme.DuoVaultColors as P

internal val panel = RoundedCornerShape(20.dp)
internal val steps = mapOf("email" to "1/6", "otp" to "2/6", "password" to "3/6", "key" to "4/6",
    "bio" to "5/6", "backup" to "6/6", "cloud" to "1/3", "mode" to "2/3", "policy" to "3/3")

@Composable
internal fun Chip(label: String, tint: androidx.compose.ui.graphics.Color = P.Accent) {
    Text(label, Modifier.background(tint.copy(.12f), panel).padding(horizontal = 12.dp, vertical = 4.dp), color = tint,
        style = MaterialTheme.typography.labelLarge)
}

@Composable
internal fun ShowcaseGrid(
    filter: Int, selected: (Int) -> Unit,
    files: List<Journey.Choice> = emptyList(), tile: @Composable (Journey.Choice) -> Unit = {},
) {
    val indexes = (0..11).filter { filter == 0 || ((it % 4 == 1) == (filter == 2)) }
    Column(Modifier.clip(panel), verticalArrangement = Arrangement.spacedBy(2.dp)) {
        indexes.chunked(3).forEach { row ->
            Row(horizontalArrangement = Arrangement.spacedBy(2.dp)) {
                row.forEach { index ->
                    Box(Modifier.weight(1f).aspectRatio(1f)) {
                        if (index < files.size) tile(files[index])
                        else {
                            val video = index % 4 == 1
                            Landscape(video, Modifier.fillMaxSize().clickable(
                                role = Role.Button, onClickLabel = if (video) "Video mẫu" else "Ảnh mẫu",
                            ) { selected(index) }, variant = index)
                            if (video) Text("00∶18", Modifier.align(Alignment.BottomEnd).padding(4.dp)
                                .background(P.Background, panel).padding(horizontal = 4.dp), color = P.Text,
                                style = MaterialTheme.typography.labelLarge)
                        }
                    }
                }
                repeat(3-row.size) { Spacer(Modifier.weight(1f)) }
            }
        }
    }
}

@Composable
internal fun ShowcaseFilters(selected: Int, change: (Int) -> Unit) {
    Row(Modifier.fillMaxWidth().background(P.Surface1, panel).padding(4.dp), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        listOf("Tất cả", "Ảnh", "Video").forEachIndexed { i, label ->
            Box(Modifier.weight(1f).heightIn(min = 48.dp).clip(panel)
                .background(if (selected == i) P.Surface3 else P.Surface1)
                .clickable(role = Role.Tab) { change(i) }.padding(4.dp), contentAlignment = Alignment.Center) {
                Text(label, color = if (selected == i) P.Text else P.TextSecondary,
                    style = MaterialTheme.typography.labelLarge)
            }
        }
    }
}

@Composable
internal fun InviteArt() {
    Box(Modifier.fillMaxWidth().padding(vertical = 24.dp), contentAlignment = Alignment.Center) {
        Box(Modifier.size(192.dp).clip(RoundedCornerShape(44.dp)).background(P.Accent.copy(.08f))
            .border(1.dp, P.Accent.copy(.4f), RoundedCornerShape(44.dp)), contentAlignment = Alignment.Center) {
            ArtIcon(R.drawable.journey_link, modifier = Modifier.size(72.dp))
        }
        Box(Modifier.align(Alignment.BottomCenter)) { Chip("Dùng một lần · 72 giờ", P.Warning) }
    }
}

internal fun actionIcon(target: String, index: Int) = when (target) {
    "close", "delete" -> R.drawable.journey_trash
    "backups", "quota" -> R.drawable.journey_cloud
    "reauth", "privacy" -> R.drawable.journey_lock
    "policy" -> R.drawable.journey_clock
    "free" -> R.drawable.journey_grid
    "onlinePolicy", "devices" -> R.drawable.journey_people
    else -> if (index % 2 == 0) R.drawable.journey_shield else R.drawable.journey_settings
}
