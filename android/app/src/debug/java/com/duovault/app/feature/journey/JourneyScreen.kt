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
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.duovault.app.R
import com.duovault.app.ui.theme.DuoVaultColors as P

@Composable
internal fun JourneyScreen(lock: () -> Unit) {
    val context = LocalContext.current
    val script = remember { context.assets.open("Journey.tsv").bufferedReader().use { it.readText() } }
    val styles = remember { layouts(script) }
    var journey by remember { mutableStateOf(Journey(script)) }
    var preview by remember { mutableIntStateOf(0) }
    var sample by remember { mutableIntStateOf(-1) }
    var filter by remember { mutableIntStateOf(0) }
    val route = journey.route
    val style = styles[route].orEmpty()
    val fixedDock = LocalDensity.current.fontScale <= 1.2f
    val go: (Journey.Choice) -> Unit = { journey = journey.select(it) }
    BackHandler {
        when {
            sample >= 0 -> sample = -1
            preview != 0 -> preview = 0
            journey.canReturn -> journey = journey.back()
            else -> lock()
        }
    }
    val body = MaterialTheme.typography.bodyLarge.copy(fontSize = 16.sp, letterSpacing = 0.sp)
    ProvideTextStyle(body) {
        Column(Modifier.fillMaxSize().background(P.Background).safeDrawingPadding()) {
            Row(Modifier.fillMaxWidth().padding(horizontal = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                if (journey.canReturn || sample >= 0) IconButton(onClick = {
                    if (sample >= 0) sample = -1 else { preview = 0; journey = journey.back() }
                }) { ArtIcon(R.drawable.journey_back, P.Text, label = "Quay lại") }
                Action("Dữ liệu mẫu", color = P.Warning, plain = true, compact = true) {
                    sample = -1
                    preview = (preview + 1) % 4
                }
                Spacer(Modifier.weight(1f))
                steps[route]?.let { Text(it, color = P.TextSecondary, style = MaterialTheme.typography.labelLarge) }
                IconButton(onClick = lock) { ArtIcon(R.drawable.journey_lock, label = "Khóa") }
            }
            if (sample >= 0) {
                Landscape(sample % 4 == 1, Modifier.fillMaxWidth().weight(1f), variant = sample)
            } else {
                key(route, preview) {
                    BoxWithConstraints(Modifier.weight(1f).fillMaxWidth()) {
                        val height = maxHeight
                        val width = maxWidth
                        Column(Modifier.verticalScroll(rememberScrollState()).heightIn(min = height)
                            .padding(horizontal = 20.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (preview == 0 && style == "sheet") {
                                if (route.startsWith("add")) Landscape(route == "addVideo", Modifier.fillMaxWidth().height(208.dp).clip(card))
                                Spacer(Modifier.weight(1f))
                                HorizontalDivider(Modifier.width(48.dp).align(Alignment.CenterHorizontally), 4.dp, P.Surface3)
                            }
                            if (preview == 0 && route in setOf("start", "unlock")) Spacer(Modifier.weight(1f))
                            if (preview == 0 && style == "dial") Dial(if (route == "bio") "◎" else "◇")
                            Text(when (route) {
                                "start" -> "Két riêng cho bạn.\nSpace cho hai người."
                                "unlock" -> "Két đang khóa"
                                "vault" -> "Két"
                                "mode" -> "Người kia xem khi nào?"
                                "invite" -> "Mời một người"
                                else -> journey.page?.title ?: "Không có dữ liệu"
                            }, color = P.Text,
                                style = MaterialTheme.typography.headlineLarge, fontWeight = FontWeight.Bold,
                                modifier = Modifier.semantics { heading() }.testTag("demo.$route"))
                            if (preview == 0 && journey.page != null) {
                                Details(journey, style, height, width)
                                if (route in setOf("vault", "room")) {
                                    val files = journey.choices.filter { it.target in media }
                                    Text("12 mục minh họa" + if (files.isEmpty()) "" else "  ·  ${files.size} tệp trong hành trình",
                                        color = P.TextSecondary)
                                    if (route == "vault") {
                                        Chip(if ("backup" in journey.flags) "Đã bật sao lưu" else "Chưa bật sao lưu")
                                        ShowcaseFilters(filter) { filter = it }
                                    }
                                    ShowcaseGrid(if (route == "vault") filter else 0, { sample = it }, files) { item ->
                                        val video = item.target.endsWith("Video") || item.target == "video"
                                        Box(Modifier.fillMaxSize().testTag("go." + item.target)
                                            .clickable(role = Role.Button, onClickLabel = item.label) { go(item) }) {
                                            Landscape(video, Modifier.fillMaxSize(), variant = if (video) 1 else 0)
                                            Text(item.label.substringBefore(" ·"), color = P.Text,
                                                style = MaterialTheme.typography.labelLarge,
                                                modifier = Modifier.align(Alignment.BottomStart).background(P.Background.copy(.8f)).padding(4.dp))
                                        }
                                    }
                                } else Gallery(journey, go)
                                if (style !in setOf("profile", "list", "options", "sheet", "messages") && !(style == "spaces" && journey.choices.none { it.target == "cloud" })) Spacer(Modifier.weight(1f))
                                Controls(journey, style, go, fixedDock)
                            } else {
                                if (preview == 2) CircularProgressIndicator(progress = { .5f })
                                Text(listOf("Thiếu dữ liệu", "Chưa có nội dung", "Đang tải…", "Không thể tải dữ liệu")[preview], color = P.Text)
                                Action("Thử lại", primary = true) { preview = 0 }
                            }
                            if (preview == 0 && route in tabs) {
                                if (style == "profile" || style == "spaces" && journey.choices.none { it.target == "cloud" }) Spacer(Modifier.weight(1f))
                                if (!fixedDock) Dock(journey, go)
                            }
                        }
                    }
                }
            }
            if (sample < 0 && preview == 0 && (route in tabs || route == "room") && fixedDock) {
                Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp),
                    horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (route == "vault") journey.choices.firstOrNull { it.target == "pick" }?.let { item ->
                        Action("Nhập", Modifier.testTag("go.pick"), primary = true, compact = true,
                            icon = R.drawable.journey_plus) { go(item) }
                    }
                    if (route == "room") journey.choices.firstOrNull { it.target == "add" }?.let { item ->
                        Action(item.label, Modifier.testTag("go.add"), primary = true,
                            icon = R.drawable.journey_plus) { go(item) }
                    }
                    if (route in tabs) Dock(journey, go)
                }
            }
        }
    }
}

private val card = RoundedCornerShape(22.dp)
private val rows = setOf("profile", "list", "options", "messages", "timeline")

@Composable
private fun Details(j: Journey, style: String, height: Dp, width: Dp) {
    val r = j.route
    val video = r.endsWith("Video") || r in setOf("video", "playing")
    val parts = j.paragraphs
    when (style) {
        "viewer" -> {
            Box(Modifier.fillMaxWidth().wrapContentWidth(unbounded = true)) {
                Landscape(video, Modifier.width(width).height((height - 260.dp).coerceAtLeast(260.dp)))
            }
            if (video) LinearProgressIndicator(progress = { if (r == "playing") .5f else 0f }, Modifier.fillMaxWidth())
        }
        "progress" -> if (r == "restore") Dial("↻") else Dial("66%", .66f)
        "quota" -> Column(Modifier.fillMaxWidth().background(P.Surface1, panel).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Chip("Miễn phí")
            Text("Dung lượng minh họa   1,8 / 5 GiB", color = P.Text)
            LinearProgressIndicator(progress = { .36f }, Modifier.fillMaxWidth())
        }
        "invite" -> InviteArt()
        "danger", "warning", "status" -> {
            val tint = when (style) { "danger" -> P.Danger; "warning" -> P.Warning; else -> P.Accent }
            Text(when (style) { "invite" -> "↗"; "status" -> "◇"; else -> "!" }, color = tint, fontSize = 32.sp,
                modifier = Modifier.background(tint.copy(.12f), card).padding(horizontal = 24.dp, vertical = 10.dp))
        }
        "clock" -> Text(when (r) { "succession" -> "7 ngày"; "delay" -> "72:00:00"; "timedOut" -> "00:00:00"; else -> "24:00:00" },
            fontFamily = FontFamily.Monospace, fontSize = 32.sp, color = P.Warning)
        "spaces" -> if (j.choices.any { it.target == "cloud" }) {
            Row(Modifier.fillMaxWidth().background(P.Surface1, panel).padding(16.dp),
                horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                Landscape(false, Modifier.size(64.dp).clip(panel), 2)
                Column(Modifier.weight(1f)) {
                    Text("Mùa hè · Minh họa", color = P.Text, fontWeight = FontWeight.Bold)
                    Chip("Theo thời hạn")
                }
                ArtIcon(R.drawable.journey_people)
            }
        }
        "space", "profile" -> Row(Modifier.fillMaxWidth().background(P.Surface1, card).padding(14.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            val alone = r == "inherited"
            val partner = "joined" in j.flags || "invited" in j.flags || "received" in j.flags
            Text(if (alone) "A" else "M", Modifier.background(P.Accent, card).padding(12.dp), P.OnAccent)
            if (style == "space") {
                if (alone || !partner) ArtIcon(R.drawable.journey_people, P.Warning,
                    Modifier.background(P.Warning.copy(.12f), card).padding(8.dp).size(20.dp))
                else Text("A", Modifier.background(P.Warning, card).padding(12.dp), P.Background)
            }
            Text(parts.first(), color = P.Text, fontWeight = FontWeight.SemiBold)
        }
    }
    parts.forEachIndexed { index, line ->
        when {
            index == 0 && style in setOf("space", "profile") -> Unit
            r == "vault" && (line.startsWith("Két trống") || line.contains(" ảnh") || line.contains(" video")) -> Unit
            r == "spaces" && line.startsWith("Chưa có Space") -> Unit
            r == "start" && index == 0 -> {
                listOf(R.drawable.journey_lock to "Xem cách mở két trên máy chính",
                    R.drawable.journey_people to "Thử chia sẻ với một người",
                    R.drawable.journey_clock to "Chọn thời hạn cho Space").forEach { (icon, label) ->
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        ArtIcon(icon, P.TextSecondary, Modifier.size(20.dp))
                        Text(label, color = P.TextSecondary)
                    }
                }
            }
            r == "start" && index == 1 -> Text(line, color = P.TextSecondary, style = MaterialTheme.typography.labelLarge)
            style == "words" && index in 1..2 -> Cells(line.split("·").mapIndexed { n, value -> "${4*(index-1)+n+1}  ${value.trim()}" }, words = true)
            style == "words" && index == 3 -> Text(line, Modifier.background(P.Warning.copy(.1f), card).padding(14.dp), P.Warning)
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
            style == "timeline" && index > 0 -> Row(Modifier.height(IntrinsicSize.Min)) {
                Box(Modifier.width(28.dp).fillMaxHeight(), contentAlignment = Alignment.TopCenter) {
                    Spacer(Modifier.width(1.dp).fillMaxHeight().background(P.Surface3))
                    Text("◉", color = P.Accent)
                }
                Text(line, Modifier.padding(start = 8.dp, bottom = 16.dp), color = P.Text)
            }
            style in rows && index > 0 -> Row(Modifier.fillMaxWidth().background(P.Surface1, RoundedCornerShape(14.dp)).padding(14.dp)) {
                Text(if (style == "timeline") "◉  " else "•  ", color = if ("read" in j.flags && style == "messages") P.TextSecondary else P.Accent)
                Text(line, color = P.Text)
            }
            style == "space" && index == 1 -> Text(line, Modifier.background(P.Accent.copy(.1f), card).padding(10.dp), P.Accent)
            else -> Text(line, color = if (index == 0) P.Text else P.TextSecondary, style = MaterialTheme.typography.bodyLarge.copy(letterSpacing = 0.sp))
        }
    }
}

@Composable
private fun Cells(values: List<String>, words: Boolean = false) {
    val large = LocalDensity.current.fontScale > 1.2f
    values.chunked(when { words && large -> 1; words || large -> 2; else -> values.size }).forEach { group ->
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
private fun Controls(j: Journey, style: String, go: (Journey.Choice) -> Unit, fixedDock: Boolean) {
    val (demo, actions) = j.choices.filterNot { it.target in media || (j.route in tabs && it.target in tabs) ||
        (fixedDock && ((j.route == "vault" && it.target == "pick") || (j.route == "room" && it.target == "add"))) }
        .partition { it.simulation() }
    @Composable fun buttons(group: List<Journey.Choice>) {
        group.forEachIndexed { index, item ->
            val row = style in rows
            if (style == "spaces" && item.target != "cloud") {
                Row(Modifier.fillMaxWidth().clip(card).background(P.Surface1).testTag("go." + item.target)
                    .clickable(role = Role.Button) { go(item) }.padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Landscape(false, Modifier.size(64.dp).clip(RoundedCornerShape(16.dp)))
                    Column(Modifier.weight(1f)) {
                        Text(item.label, color = P.Text, fontWeight = FontWeight.Bold)
                        val status = when {
                            "trashed" in j.flags -> "24 giờ"
                            "expired" in j.flags -> "Hết hạn"
                            "online" in j.flags -> "Cùng online"
                            "timed" in j.flags -> "24 giờ từ lúc tham gia"
                            else -> "Tự do"
                        }
                        Text(status, color = P.Accent)
                    }
                    Text("M", Modifier.background(P.Accent, card).padding(9.dp), P.OnAccent)
                    if ("joined" in j.flags || "received" in j.flags) Text("A", Modifier.background(P.Warning, card).padding(9.dp), P.Background)
                }
                return@forEachIndexed
            }
            val option = j.route == "mode"
            Action(if (item.target == "pick" && j.route == "vault") "Nhập" else item.label,
                Modifier.testTag("go." + item.target), primary = index == 0 && !row,
                destructive = item.destructive() || j.route == "immediate", row = row,
                plain = j.route == "start" && index == 1, grouped = style == "profile", option = option,
                icon = when {
                    item.destructive() -> R.drawable.journey_trash
                    item.target == "pick" -> R.drawable.journey_plus
                    row -> actionIcon(item.target, index)
                    else -> null
                },
                subtitle = if (option) listOf("Hết hạn thì ngừng xem", "Mai duyệt từng phiên", "Bất cứ khi nào có mạng")[index] else null,
            ) { go(item) }
            if (style == "profile" && index != group.lastIndex) HorizontalDivider(color = P.Surface3)
        }
    }
    if (style == "profile") {
        actions.filterNot { it.destructive() }.chunked(4).forEach { group ->
            Column(Modifier.fillMaxWidth().clip(panel).background(P.Surface1)) { buttons(group) }
        }
        buttons(actions.filter { it.destructive() })
    } else buttons(actions)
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
                ArtIcon(listOf(R.drawable.journey_grid, R.drawable.journey_people, R.drawable.journey_settings)[i], tint)
                Text(listOf("Két", "Space", "Cài đặt")[i], color = tint, textAlign = TextAlign.Center)
            }
        }
    }
}

@Composable
private fun Action(label: String, modifier: Modifier = Modifier, primary: Boolean = false,
    color: Color = P.Text, destructive: Boolean = false, row: Boolean = false, plain: Boolean = false,
    grouped: Boolean = false, compact: Boolean = false, option: Boolean = false, icon: Int? = null,
    subtitle: String? = null, click: () -> Unit) {
    val tint = when { destructive -> P.Danger; primary -> P.OnAccent; else -> color }
    val fill = when { destructive -> P.Danger.copy(.12f); primary -> P.Accent; plain -> Color.Transparent; grouped -> Color.Transparent; row -> P.Surface1; else -> P.Surface2 }
    Row(modifier.then(if (plain || compact) Modifier else Modifier.fillMaxWidth()).heightIn(min = 50.dp)
        .clip(RoundedCornerShape(18.dp)).background(fill).clickable(role = Role.Button, onClick = click)
        .padding(horizontal = if (plain) 4.dp else 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.Center) {
        if (icon != null) ArtIcon(icon, tint, Modifier.padding(end = 12.dp).size(20.dp))
        Column(if (row) Modifier.weight(1f) else Modifier) {
            Text(label, color = tint, style = if (compact) MaterialTheme.typography.labelLarge else
                MaterialTheme.typography.bodyLarge.copy(letterSpacing = 0.sp), fontWeight = FontWeight.SemiBold,
                textAlign = if (row) TextAlign.Start else TextAlign.Center)
            if (subtitle != null) Text(subtitle, color = P.TextSecondary, style = MaterialTheme.typography.labelLarge)
        }
        if (option) Box(Modifier.size(16.dp).border(1.dp, P.TextSecondary, RoundedCornerShape(50)))
        else if (row) Text("›", color = tint, fontSize = 20.sp)
    }
}
