package com.duovault.app.feature.journey

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.duovault.app.ui.theme.DuoVaultColors as P

@Composable
internal fun JourneyScreen(lock: () -> Unit) {
    val context = LocalContext.current
    val script = remember { context.assets.open("Journey.tsv").bufferedReader().use { it.readText() } }
    val styles = remember { layouts(script) }
    var journey by remember { mutableStateOf(Journey(script)) }
    var preview by remember { mutableIntStateOf(0) }
    val route = journey.route
    val style = styles[route].orEmpty()
    val go: (Journey.Choice) -> Unit = { journey = journey.select(it) }
    BackHandler {
        when {
            preview != 0 -> preview = 0
            journey.canReturn -> journey = journey.back()
            else -> lock()
        }
    }
    Column(Modifier.fillMaxSize().background(P.Background).safeDrawingPadding()) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 20.dp), horizontalArrangement = Arrangement.SpaceBetween) {
            Action("Dữ liệu mẫu", color = P.Warning, plain = true) { preview = (preview + 1) % 4 }
            Action("Khóa", color = P.Accent, plain = true, click = lock)
        }
        key(route, preview) {
            BoxWithConstraints(Modifier.fillMaxSize()) {
                val height = maxHeight
                Column(Modifier.verticalScroll(rememberScrollState()).heightIn(min = height)
                    .padding(horizontal = 20.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    if (preview == 0 && style == "sheet") {
                        if (route.startsWith("add")) Landscape(route == "addVideo", Modifier.fillMaxWidth().height(208.dp).clip(card))
                        Spacer(Modifier.weight(1f))
                        HorizontalDivider(Modifier.width(48.dp).align(Alignment.CenterHorizontally), 4.dp, P.Surface3)
                    }
                    if (preview == 0 && style == "dial") Dial(if (route == "bio") "◎" else "◇")
                    Text(journey.page?.title ?: "Không có dữ liệu", color = P.Text,
                        style = MaterialTheme.typography.headlineLarge, fontWeight = FontWeight.Bold,
                        modifier = Modifier.semantics { heading() }.testTag("demo.$route"))
                    if (preview == 0 && journey.page != null) {
                        Details(journey, style)
                        Gallery(journey, go)
                        if (style !in setOf("profile", "list", "options", "sheet", "messages")) Spacer(Modifier.weight(1f))
                        Controls(journey, style, go)
                    } else {
                        if (preview == 2) CircularProgressIndicator(progress = { .5f })
                        Text(listOf("Thiếu dữ liệu", "Chưa có nội dung", "Đang tải…", "Không thể tải dữ liệu")[preview], color = P.Text)
                        Action("Thử lại", primary = true) { preview = 0 }
                    }
                    if (journey.canReturn && route !in tabs) Action("Quay lại", color = P.TextSecondary, plain = true,
                        modifier = Modifier.fillMaxWidth()) { preview = 0; journey = journey.back() }
                    if (preview == 0 && route in tabs) {
                        if (style == "profile") Spacer(Modifier.weight(1f))
                        Dock(journey, go)
                    }
                }
            }
        }
    }
}

private val card = RoundedCornerShape(22.dp)
private val rows = setOf("profile", "list", "options", "messages", "timeline")

@Composable
private fun Details(j: Journey, style: String) {
    val r = j.route
    val video = r.endsWith("Video") || r in setOf("video", "playing")
    val parts = j.paragraphs
    when (style) {
        "viewer" -> {
            Landscape(video, Modifier.fillMaxWidth().height(420.dp))
            if (video) LinearProgressIndicator(progress = { if (r == "playing") .5f else 0f }, Modifier.fillMaxWidth())
        }
        "progress" -> if (r == "restore") Dial("↻") else Dial("66%", .66f)
        "quota" -> {
            val full = "owns" in j.flags || "trashed" in j.flags
            Dial(if (full) "1/1" else "0/1", if (full) 1f else 0f)
        }
        "danger", "warning", "status", "invite" -> {
            val tint = when (style) { "danger" -> P.Danger; "warning" -> P.Warning; else -> P.Accent }
            Text(when (style) { "invite" -> "↗"; "status" -> "◇"; else -> "!" }, color = tint, fontSize = 32.sp,
                modifier = Modifier.background(tint.copy(.12f), card).padding(horizontal = 24.dp, vertical = 10.dp))
        }
        "clock" -> Text(when (r) { "succession" -> "7 ngày"; "delay" -> "72:00:00"; "timedOut" -> "00:00:00"; else -> "24:00:00" },
            fontFamily = FontFamily.Monospace, fontSize = 32.sp, color = P.Warning)
        "spaces" -> if (j.choices.any { it.target == "cloud" }) Dial("+")
        "grid" -> if (r == "vault" && j.choices.none { it.target in media }) Dial("◇")
        "space", "profile" -> Row(Modifier.fillMaxWidth().background(P.Surface1, card).padding(14.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            val alone = r == "inherited"
            val partner = "joined" in j.flags || "invited" in j.flags || "received" in j.flags
            Text(if (alone) "A" else "M", Modifier.background(P.Accent, card).padding(12.dp), P.OnAccent)
            if (style == "space") Text(if (alone || !partner) "+" else "A", Modifier.background(P.Warning, card).padding(12.dp), P.Background)
            Text(parts.first(), color = P.Text, fontWeight = FontWeight.SemiBold)
        }
    }
    parts.forEachIndexed { index, line ->
        when {
            index == 0 && style in setOf("space", "profile") -> Unit
            style == "words" && index in 1..2 -> Cells(line.split("·").map { it.trim() })
            style == "digits" && index == 0 -> {
                Text(line.substringBefore("•"), color = P.TextSecondary)
                Cells(line.filter { it.isDigit() }.map { it.toString() })
            }
            style == "code" && index == 1 -> Text(line.replace(" ", ""), color = P.Accent,
                fontSize = 32.sp, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(vertical = 24.dp))
            style == "field" && index == 0 && r in setOf("email", "password", "changeEmail") -> {
                Text(line, Modifier.fillMaxWidth().border(1.dp, P.Accent, card).padding(16.dp), P.Text)
                if (r == "password") HorizontalDivider(Modifier.fillMaxWidth(.85f), 4.dp, P.Accent)
            }
            style in rows && index > 0 -> Row(Modifier.fillMaxWidth().background(P.Surface1, RoundedCornerShape(14.dp)).padding(14.dp)) {
                Text(if (style == "timeline") "◉  " else "•  ", color = if ("read" in j.flags && style == "messages") P.TextSecondary else P.Accent)
                Text(line, color = P.Text)
            }
            style == "space" && index == 1 -> Text(line, Modifier.background(P.Accent.copy(.1f), card).padding(10.dp), P.Accent)
            else -> Text(line, color = if (index == 0) P.Text else P.TextSecondary, style = MaterialTheme.typography.bodyLarge)
        }
    }
}

@Composable
private fun Cells(values: List<String>) {
    values.chunked(if (LocalDensity.current.fontScale > 1.2f) 2 else values.size).forEach { group ->
        Row(horizontalArrangement = Arrangement.spacedBy(5.dp)) {
            group.forEach {
                Text(it, Modifier.weight(1f).background(P.Surface2, RoundedCornerShape(12.dp)).padding(vertical = 16.dp),
                    color = P.Text, textAlign = TextAlign.Center, fontFamily = FontFamily.Monospace)
            }
        }
    }
}

@Composable
private fun Gallery(j: Journey, go: (Journey.Choice) -> Unit) {
    val files = j.choices.filter { it.target in media }
    if (files.isEmpty()) return
    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        files.forEach { item ->
            val video = item.target.endsWith("Video") || item.target == "video"
            Column(Modifier.weight(1f).clip(RoundedCornerShape(16.dp)).background(P.Surface1)
                .testTag("go." + item.target).clickable(role = Role.Button) { go(item) }) {
                Box {
                    Landscape(video, Modifier.fillMaxWidth().height(154.dp))
                    if (video) Text("▶ 00∶18", Modifier.align(Alignment.BottomEnd).background(P.Background).padding(5.dp), P.Text)
                }
                Text(item.label, Modifier.padding(10.dp), color = P.Text)
            }
        }
        if (files.size == 1) Spacer(Modifier.weight(1f))
    }
}

@Composable
private fun Controls(j: Journey, style: String, go: (Journey.Choice) -> Unit) {
    val (demo, actions) = j.choices.filterNot { it.target in media || (j.route in tabs && it.target in tabs) }
        .partition { it.simulation() }
    actions.forEachIndexed { index, item ->
        val row = style in rows
        if (style == "spaces" && item.target != "cloud") {
            Landscape(false, Modifier.fillMaxWidth().height(112.dp).clip(card))
        }
        Action(item.label, Modifier.testTag("go." + item.target), primary = index == 0 && !row,
            destructive = item.destructive() || j.route == "immediate", row = row) { go(item) }
    }
    if (demo.isNotEmpty()) {
        HorizontalDivider(color = P.Surface3)
        Text("Mô phỏng", color = P.Warning, style = MaterialTheme.typography.labelLarge)
        demo.forEach { item ->
            Action(item.label, Modifier.testTag("go." + item.target), color = P.Warning, destructive = item.destructive()) { go(item) }
        }
    }
}

@Composable
private fun Dock(j: Journey, go: (Journey.Choice) -> Unit) {
    Row(Modifier.fillMaxWidth().background(P.Surface1, card).padding(4.dp)) {
        tabs.forEachIndexed { i, target ->
            val active = target == j.route
            Column(Modifier.weight(1f).heightIn(min = 56.dp).testTag(if (active) "selected" else "go.$target")
                .clickable(enabled = !active, role = Role.Tab) {
                    j.choices.find { it.target == target }?.let(go) ?: j.choices.find { it.target == "vault" }?.let { vault ->
                        go(vault)
                        j.select(vault).choices.find { it.target == target }?.let(go)
                    }
                }, horizontalAlignment = Alignment.CenterHorizontally) {
                val tint = if (active) P.Accent else P.TextSecondary
                Text(listOf("▦", "◫", "⚙")[i], color = tint, fontSize = 22.sp)
                Text(listOf("Két", "Space", "Cài đặt")[i], color = tint, textAlign = TextAlign.Center)
            }
        }
    }
}

@Composable
private fun Action(label: String, modifier: Modifier = Modifier, primary: Boolean = false,
    color: Color = P.Text, destructive: Boolean = false, row: Boolean = false, plain: Boolean = false, click: () -> Unit) {
    val tint = when { destructive -> P.Danger; primary -> P.OnAccent; else -> color }
    val fill = when { destructive -> P.Danger.copy(.12f); primary -> P.Accent; plain -> Color.Transparent; row -> P.Surface1; else -> P.Surface2 }
    Row(modifier.then(if (plain) Modifier else Modifier.fillMaxWidth()).heightIn(min = 50.dp)
        .clip(RoundedCornerShape(18.dp)).background(fill).clickable(role = Role.Button, onClick = click)
        .padding(horizontal = if (plain) 4.dp else 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.Center) {
        Text(label, color = tint, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold,
            textAlign = if (row) TextAlign.Start else TextAlign.Center, modifier = if (row) Modifier.weight(1f) else Modifier)
        if (row) Text("›", color = tint, fontSize = 22.sp)
    }
}
