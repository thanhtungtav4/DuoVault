package com.duovault.app.feature.journey

import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.selection.selectable
import androidx.compose.ui.platform.testTag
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
    "backups" -> R.drawable.journey_cloud
    "quota" -> R.drawable.journey_quota
    "changeEmail", "delay", "changed" -> R.drawable.journey_mail
    "inbox", "secondaryInbox", "notice" -> R.drawable.journey_bell
    "reauth", "privacy" -> R.drawable.journey_lock
    "policy" -> R.drawable.journey_clock
    "free" -> R.drawable.journey_grid
    "onlinePolicy", "devices" -> R.drawable.journey_people
    else -> if (index % 2 == 0) R.drawable.journey_shield else R.drawable.journey_settings
}

@Composable
internal fun ColumnScope.ModeChoices(choices: List<Journey.Choice>, go: (Journey.Choice) -> Unit) {
    var selection by remember { mutableIntStateOf(0) }
    val icons = listOf(R.drawable.journey_clock, R.drawable.journey_people, R.drawable.journey_grid)
    val summaries = listOf("Hết hạn thì ngừng xem", "Mai duyệt từng phiên", "Bất cứ khi nào có mạng")
    choices.forEachIndexed { index, item ->
        val active = selection == index
        Row(Modifier.fillMaxWidth().clip(panel).background(if (active) P.Accent.copy(.12f) else P.Surface1)
            .border(1.dp, if (active) P.Accent else P.Surface3, panel)
            .testTag("go." + item.target).selectable(selected = active, role = Role.RadioButton) { selection = index }
            .padding(12.dp), horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalAlignment = Alignment.CenterVertically) {
            ArtIcon(icons[index])
            Column(Modifier.weight(1f)) {
                Text(item.label, color = P.Text)
                Text(summaries[index], color = P.TextSecondary, style = MaterialTheme.typography.labelLarge)
            }
            RadioButton(active, onClick = null)
        }
    }
    if (selection == 0) Chip("24 giờ")
    Spacer(Modifier.weight(1f))
    Button(onClick = { go(choices[selection]) }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
        .testTag("mode.continue"), colors = ButtonDefaults.buttonColors(containerColor = P.Accent, contentColor = P.OnAccent)) {
        Text("Tiếp tục")
    }
}

@Composable
internal fun ExhibitSpaces(summerStatus: String) {
    val names = listOf("Mùa hè", "Hai đứa mình", "Kỷ niệm một năm")
    val status = listOf(summerStatus, "Cùng online", "Hết hạn")
    Text("Gói miễn phí · 1 Space sở hữu · 2 Space tham gia", color = P.TextSecondary)
    names.forEachIndexed { index, name ->
        Row(Modifier.fillMaxWidth().background(P.Surface1, panel).padding(12.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
            Landscape(index == 1, Modifier.size(52.dp).clip(panel), index * 2)
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(name, color = P.Text, style = MaterialTheme.typography.titleMedium)
                Chip(status[index], if (index == 2) P.Warning else P.Accent)
            }
            ArtIcon(R.drawable.journey_people, P.TextSecondary)
        }
    }
}

@Composable
internal fun InvitePattern() {
    Box(Modifier.fillMaxWidth().padding(vertical = 8.dp), contentAlignment = Alignment.Center) {
        Canvas(Modifier.size(168.dp).clip(panel).background(P.Text).padding(12.dp)) {
            val cell = size.width / 29
            for (y in 0..28) for (x in 0..28) {
                val left = if (x < 7) x else x - 22
                val top = if (y < 7) y else y - 22
                val finder = (x < 7 && y < 7) || (x >= 22 && y < 7) || (x < 7 && y >= 22)
                val border = left == 0 || left == 6 || top == 0 || top == 6
                val middle = left in 2..4 && top in 2..4
                if ((finder && (border || middle)) || (!finder && ((x * 73 + y * 193 + x * y * 7) % 11 < 5))) {
                    drawRect(P.Background, androidx.compose.ui.geometry.Offset(x * cell, y * cell),
                        androidx.compose.ui.geometry.Size(cell * .92f, cell * .92f))
                }
            }
        }
    }
    Text("Mã minh họa, không quét được", color = P.Warning, modifier = Modifier.fillMaxWidth(),
        textAlign = androidx.compose.ui.text.style.TextAlign.Center)
    Text("duetvault.example.invalid/i/mau", Modifier.fillMaxWidth().background(P.Surface1, panel).padding(12.dp),
        color = P.TextSecondary)
}


@Composable
internal fun Avatar(initial: String, fill: androidx.compose.ui.graphics.Color, tint: androidx.compose.ui.graphics.Color) {
    Box(Modifier.size(40.dp).background(fill, androidx.compose.foundation.shape.CircleShape),
        contentAlignment = Alignment.Center) {
        Text(initial, color = tint, style = MaterialTheme.typography.labelLarge)
    }
}
