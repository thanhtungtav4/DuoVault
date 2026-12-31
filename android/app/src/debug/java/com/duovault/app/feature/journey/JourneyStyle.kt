package com.duovault.app.feature.journey

internal fun layouts(source: String) = buildMap {
    source.lineSequence().filter { it.startsWith("#layout ") }.forEach {
        val fields = it.split(" ")
        fields.drop(2).forEach { route -> put(route, fields[1]) }
    }
}

internal fun Journey.Choice.simulation() = label.contains("mô phỏng", ignoreCase = true) ||
    label.startsWith("Thử ") || label in setOf("Xem với vai An", "Chuyển sang Mai", "An mở lời mời",
    "Mai xem sự kiện", "Vai An · Thông báo", "Chạy lại từ đầu", "Cloud xác nhận", "An chấp nhận")

internal fun Journey.Choice.destructive() = label.lowercase().let {
    it.contains("xóa") || it.contains("thu hồi") || it.contains("xác nhận rời") ||
        it == "rời space" || target in setOf("trash", "closing", "closed") && label != "Khôi phục 24 giờ"
}

internal val tabs = listOf("vault", "spaces", "settings")
internal val media = setOf("photo", "video", "spacePhoto", "spaceVideo", "guestPhoto", "guestVideo",
    "auxPhoto", "auxVideo", "importPhoto", "importVideo", "addPhoto", "addVideo")
