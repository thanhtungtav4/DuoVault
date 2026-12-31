#if DEBUG
import SwiftUI

private let tabs = ["vault", "spaces", "settings"]
private let media = ["photo", "video", "spacePhoto", "spaceVideo", "guestPhoto", "guestVideo",
                     "auxPhoto", "auxVideo", "importPhoto", "importVideo", "addPhoto", "addVideo"]
private let rows = ["profile", "list", "options", "messages", "timeline"]

private extension Journey.Choice {
    var simulation: Bool {
        label.lowercased().contains("mô phỏng") || label.hasPrefix("Thử ") ||
        ["Xem với vai An", "Chuyển sang Mai", "An mở lời mời", "Mai xem sự kiện", "Vai An · Thông báo",
         "Chạy lại từ đầu", "Cloud xác nhận", "An chấp nhận"].contains(label)
    }
    var destructive: Bool {
        let text = label.lowercased()
        return text.contains("xóa") || text.contains("thu hồi") || text.contains("xác nhận rời") ||
            text == "rời space" || (["trash", "closing", "closed"].contains(target) && label != "Khôi phục 24 giờ")
    }
}

struct JourneyView: View {
    @State private var journey = Journey()
    @State private var preview = 0
    @State private var sample: Int?
    @State private var filter = 0
    @State private var unavailable: String?
    @State private var sheetSource: Journey?
    private let sheetBackdrops: Set<String> = ["original", "renew", "session"]
    private let centeredStyles: Set<String> = ["warning", "danger", "status", "clock", "code", "progress"]
    private let steps = ["email": "1/6", "otp": "2/6", "password": "3/6", "key": "4/6", "bio": "5/6",
                         "backup": "6/6", "cloud": "1/3", "mode": "2/3", "policy": "3/3"]
    private let displayTitles = ["start": "Két riêng cho bạn.\nSpace cho hai người.", "unlock": "Két đang khóa",
                                 "vault": "Két", "mode": "Người kia xem khi nào?", "invite": "Mời một người"]
    @Environment(\.dynamicTypeSize) private var typeSize
    let lock: () -> Void

    private static let layouts: [String: String] = {
        var result = [String: String]()
        for line in Journey.source.split(separator: "\n") where line.hasPrefix("#layout ") {
            let fields = line.split(separator: " ")
            for key in fields.dropFirst(2) { result[String(key)] = String(fields[1]) }
        }
        return result
    }()
    private var route: String { journey.route }
    private var style: String { Self.layouts[route] ?? "" }
    private var hasSpace: Bool { route == "spaces" && !journey.choices.contains { $0.target == "cloud" } }
    private var root: Bool { tabs.contains(route) }
    private var viewerVideo: Bool { route.hasSuffix("Video") || ["video", "playing"].contains(route) }
    private var centerShort: Bool {
        centeredStyles.contains(style) || (!root && ["list", "messages", "space", "options"].contains(style)
            && journey.choices.count == 1 && journey.paragraphs.count <= 2)
    }

    private func select(_ item: Journey.Choice) {
        sheetSource = sheetBackdrops.contains(item.target) ? journey : nil
        journey.select(item)
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                if journey.canReturn || sample != nil {
                    Button {
                        if sample != nil { sample = nil } else { preview = 0; journey.back() }
                    } label: { toolbarIcon("chevron.left") }
                    .accessibilityLabel("Quay lại")
                }
                Button("Dữ liệu mẫu") { sample = nil; preview = (preview + 1) % 4 }
                    .font(.caption.weight(.semibold)).foregroundStyle(Theme.warning).frame(minHeight: 48)
                    .accessibilityHint("Đổi trạng thái trống, đang tải, lỗi hoặc nội dung")
                Spacer()
                if let step = steps[route] { Text(step).font(.caption).foregroundStyle(Theme.textSecondary) }
                if route == "spaces", preview == 0, let item = journey.choices.first(where: { $0.target == "cloud" }) {
                    Button { select(item) } label: { toolbarIcon("plus", tint: Theme.accent) }
                        .accessibilityLabel("Tạo Space").accessibilityIdentifier("go.cloud")
                }
                Button(action: lock) { toolbarIcon("lock", tint: Theme.accent) }.accessibilityLabel("Khóa")
            }
            .buttonStyle(.plain).padding(.horizontal, 16)
            if let sample {
                JourneyLandscape(video: sample % 4 == 1, variant: sample)
            } else {
                GeometryReader { bounds in
                    ScrollView {
                        VStack(alignment: .leading, spacing: 10) {
                            if preview == 0 {
                                if ["start", "unlock"].contains(route) || centerShort { Spacer(minLength: 16) }
                                if style == "sheet" {
                                    if route.hasPrefix("add") {
                                        JourneyLandscape(video: route == "addVideo").frame(height: 208)
                                            .clipShape(RoundedRectangle(cornerRadius: 22))
                                    }
                                    if sheetBackdrops.contains(route), let source = sheetSource {
                                        sheetBackdrop(source)
                                    } else { Spacer() }
                                    Capsule().fill(Theme.surface3).frame(width: 48, height: 4).frame(maxWidth: .infinity)
                                }
                                if style == "dial" { JourneyDial(symbol: route == "bio" ? "faceid" : "lock.fill") }
                            }
                            if style != "viewer" || preview != 0 {
                                Text(displayTitles[route] ?? journey.page?.title.replacingOccurrences(of: "\\n", with: "\n") ?? "Không có dữ liệu")
                                    .font(.largeTitle.bold()).accessibilityAddTraits(.isHeader)
                                    .accessibilityIdentifier("demo." + route)
                                    .frame(maxWidth: .infinity, alignment: route == "unlock" ? .center : .leading)
                                    .multilineTextAlignment(route == "unlock" ? .center : .leading)
                            }
                            if preview == 0, journey.page != nil {
                                illustration
                                paragraphs
                                if ["vault", "room"].contains(route) { showcase } else if style != "viewer" { gallery }
                                if route != "mode" && (centerShort || !["profile", "list", "options", "sheet", "messages", "viewer"].contains(style)) && !hasSpace {
                                    Spacer()
                                }
                                if route == "mode" {
                                    JourneyModeChoices(choices: journey.choices, choose: select)
                                } else { controls }
                            } else {
                                if preview == 2 { ProgressView(value: 0.5) }
                                Text(["Thiếu dữ liệu", "Chưa có nội dung", "Đang tải…", "Không thể tải dữ liệu"][preview])
                                Button("Thử lại") { preview = 0 }.buttonStyle(JourneyButton(primary: true))
                            }
                            if preview == 0 && root {
                                if style == "profile" || hasSpace { Spacer() }
                                if typeSize.isAccessibilitySize { dock }
                            }
                        }
                        .frame(maxWidth: .infinity, minHeight: max(0, bounds.size.height - 16), alignment: .topLeading)
                        .padding(.horizontal, 20).padding(.vertical, 8)
                    }
                    .background {
                        if style == "viewer", preview == 0 { JourneyLandscape(video: viewerVideo) }
                    }
                    .id(route + String(preview))
                }
                if preview == 0 && (root || route == "room") && !typeSize.isAccessibilitySize {
                    VStack(alignment: .trailing, spacing: 4) {
                        if route == "vault", let item = journey.choices.first(where: { $0.target == "pick" }) {
                            Button { select(item) } label: { Label("Nhập", systemImage: "plus") }
                                .buttonStyle(JourneyButton(primary: true, compact: true))
                                .accessibilityIdentifier("go.pick")
                        }
                        if route == "room", let item = journey.choices.first(where: { $0.target == "add" }) {
                            Button { select(item) } label: { Label(item.label, systemImage: "plus") }
                                .buttonStyle(JourneyButton(primary: true)).accessibilityIdentifier("go.add")
                        }
                        if root { dock }
                    }.padding(.horizontal, 16).padding(.bottom, 4)
                }
            }
        }
        .foregroundStyle(Theme.text)
        .alert(unavailable ?? "", isPresented: Binding(
            get: { unavailable != nil }, set: { if !$0 { unavailable = nil } }
        )) {
            Button("Đóng") { unavailable = nil }
        } message: { Text("Chưa có trong bản mẫu") }
    }

    @ViewBuilder private var illustration: some View {
        switch style {
        case "viewer":
            VStack(alignment: .leading, spacing: 4) {
                Text(journey.page?.title ?? "").font(.headline)
                    .accessibilityAddTraits(.isHeader).accessibilityIdentifier("demo." + route)
                Text(journey.paragraphs.joined(separator: " · ")).font(.caption).foregroundStyle(Theme.textSecondary)
            }.padding(16).background(Theme.background.opacity(0.78), in: RoundedRectangle(cornerRadius: 16))
            Spacer(minLength: 216)
            if viewerVideo { ProgressView(value: route == "playing" ? 0.5 : 0).tint(Theme.accent) }
            let owner = ["photo", "video", "playing", "spacePhoto", "spaceVideo"].contains(route)
            let tools = Array(["Vào Space", "Xuất", "Thông tin", "Xóa"].enumerated()).filter { owner || $0.offset == 2 }
            LazyVGrid(columns: Array(repeating: GridItem(.flexible()), count: owner ? (typeSize.isAccessibilitySize ? 2 : 4) : 1)) {
                ForEach(tools, id: \.offset) { index, title in
                    Button { unavailable = title } label: {
                        VStack(spacing: 4) {
                            Image(systemName: ["person.2", "square.and.arrow.up", "info.circle", "trash"][index])
                            Text(title).font(.caption).multilineTextAlignment(.center)
                        }.frame(maxWidth: .infinity, minHeight: 48).contentShape(Rectangle())
                    }.buttonStyle(.plain).foregroundStyle(index == 3 ? Theme.danger : Theme.text)
                        .accessibilityLabel(title)
                }
            }.background(Theme.background.opacity(0.78), in: RoundedRectangle(cornerRadius: 20))
        case "progress":
            if route == "restore" { JourneyDial(symbol: "arrow.clockwise") }
            else { JourneyDial(mark: "66%", progress: 0.66) }
        case "quota":
            VStack(alignment: .leading, spacing: 12) {
                chip("Miễn phí")
                Text("Dung lượng minh họa   1,8 / 5 GiB")
                ProgressView(value: 0.36).tint(Theme.accent)
                ForEach(["Space sở hữu", "Space tham gia", "Trần đóng góp"].enumerated().map { $0 }, id: \.offset) { i, label in
                    Divider()
                    HStack {
                        Text(label)
                        Spacer()
                        Text(["1/1", "2/3", "1,25 GiB"][i]).foregroundStyle(Theme.accent)
                    }
                }
                chip("Trả phí · Chưa công bố giá", tint: Theme.warning)
            }.padding(16).frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.surface1, in: RoundedRectangle(cornerRadius: 20))
        case "invite":
            JourneyInvitePattern()
            chip("Dùng một lần · 72 giờ", tint: Theme.warning)
            Text("duetvault.example.invalid/i/mau").padding(12).frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.surface1, in: RoundedRectangle(cornerRadius: 16))
        case "danger", "warning", "status":
            let tint = style == "danger" ? Theme.danger : style == "warning" ? Theme.warning : Theme.accent
            let symbol = style == "status" ? "checkmark.shield" : "exclamationmark.triangle"
            Image(systemName: symbol).font(.largeTitle).foregroundStyle(tint)
                .frame(width: 88, height: 88).background(tint.opacity(0.12), in: RoundedRectangle(cornerRadius: 20))
                .overlay(RoundedRectangle(cornerRadius: 20).stroke(tint.opacity(0.32)))
                .frame(maxWidth: .infinity).padding(.vertical, 12).accessibilityHidden(true)
        case "clock":
            VStack(spacing: 8) {
                Image(systemName: "clock").font(.title2).accessibilityHidden(true)
                Text(["succession": "7 ngày", "delay": "72:00:00", "timedOut": "00:00:00"][route] ?? "24:00:00")
                    .font(.largeTitle.monospacedDigit())
            }.foregroundStyle(Theme.warning).padding(16).frame(maxWidth: .infinity)
                .background(Theme.surface1, in: RoundedRectangle(cornerRadius: 20))
        case "spaces":
            Text("Gói miễn phí · 1 Space sở hữu · 2 Space tham gia").foregroundStyle(Theme.textSecondary)
            ForEach(Array(["Mùa hè", "Hai đứa mình", "Kỷ niệm một năm"].enumerated()), id: \.offset) { index, title in
                HStack(spacing: 12) {
                    JourneyLandscape(video: index == 1, variant: index * 2).frame(width: 52, height: 52)
                        .clipShape(RoundedRectangle(cornerRadius: 16))
                    VStack(alignment: .leading, spacing: 4) {
                        Text(title).font(.headline)
                        chip([spaceStatus, "Cùng online", "Hết hạn"][index], tint: index == 2 ? Theme.warning : Theme.accent)
                    }
                    Spacer(minLength: 8)
                    Image(systemName: "person.2").foregroundStyle(Theme.textSecondary).accessibilityHidden(true)
                }.padding(12).background(Theme.surface1, in: RoundedRectangle(cornerRadius: 20))
            }
        case "space", "profile":
            let alone = route == "inherited"
            let partner = !journey.flags.isDisjoint(with: ["joined", "invited", "received"])
            HStack {
                Text(alone ? "A" : "M").padding(10).background(Theme.accent, in: Circle()).foregroundStyle(Theme.onAccent)
                if style == "space" {
                    if alone || !partner {
                        Image(systemName: "person.2").foregroundStyle(Theme.warning).padding(8)
                            .background(Theme.warning.opacity(0.12), in: Circle()).accessibilityHidden(true)
                    } else {
                        Text("A").padding(10).background(Theme.warning, in: Circle()).foregroundStyle(Theme.background)
                    }
                }
                Text(journey.paragraphs.first ?? "").font(.headline)
            }
            .padding(14).frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.surface1, in: RoundedRectangle(cornerRadius: 22))
        default: EmptyView()
        }
    }

    private func cells(_ values: [String], words: Bool = false) -> some View {
        let columns = words ? (typeSize >= .xxLarge ? 1 : 2) : (typeSize >= .xxLarge ? 2 : values.count)
        return LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 5), count: columns)) {
            ForEach(values.indices, id: \.self) { i in
                Text(values[i]).font(.body.monospaced()).padding(.vertical, 16)
                    .frame(maxWidth: .infinity).background(Theme.surface2, in: RoundedRectangle(cornerRadius: 12))
            }
        }
    }

    private var paragraphs: some View {
        ForEach(Array(journey.paragraphs.enumerated()), id: \.offset) { i, line in
            if i == 0 && ["space", "profile"].contains(style) {
                EmptyView()
            } else if style == "viewer" || (route == "link" && i == 0) || (route == "otp" && i == 2) {
                EmptyView()
            } else if route == "vault" && (line.hasPrefix("Két trống") || line.contains(" ảnh") || line.contains(" video")) {
                EmptyView()
            } else if route == "spaces" && line.hasPrefix("Chưa có Space") {
                EmptyView()
            } else if route == "unlock" {
                Text(line).foregroundStyle(Theme.textSecondary).multilineTextAlignment(.center).frame(maxWidth: .infinity)
            } else if style == "words" && i == 0 {
                chip(line, tint: Theme.warning)
            } else if ["quota", "spaces"].contains(route) {
                Text(line).foregroundStyle(Theme.textSecondary).padding(12).frame(maxWidth: .infinity, alignment: .leading)
                    .background(Theme.surface1, in: RoundedRectangle(cornerRadius: 16))
            } else if route == "start" && i == 0 {
                Label("Xem cách mở két trên máy chính", systemImage: "lock")
                Label("Thử chia sẻ với một người", systemImage: "person.2")
                Label("Chọn thời hạn cho Space", systemImage: "clock")
            } else if route == "start" && i == 1 {
                Text(line).font(.caption).foregroundStyle(Theme.textSecondary)
            } else if style == "words" && (1...2).contains(i) {
                cells(line.components(separatedBy: "·").enumerated().map { n, value in
                    "\(4 * (i - 1) + n + 1)  " + value.trimmingCharacters(in: .whitespaces)
                }, words: true)
            } else if style == "words" && i == 3 {
                Text(line).padding(14).foregroundStyle(Theme.warning)
                    .background(Theme.warning.opacity(0.1), in: RoundedRectangle(cornerRadius: 16))
            } else if style == "digits" && i == 0 {
                Text(journey.paragraphs.last ?? "").foregroundStyle(Theme.textSecondary)
                cells(line.filter(\.isNumber).map(String.init))
            } else if style == "code" && i == 1 {
                Text(line.replacingOccurrences(of: " ", with: "")).font(.largeTitle.bold().monospaced())
                    .foregroundStyle(Theme.accent).padding(.vertical, 24)
            } else if style == "field" && i == 0 && ["email", "password", "changeEmail"].contains(route) {
                Text(line).padding(16).frame(maxWidth: .infinity, alignment: .leading)
                    .overlay(RoundedRectangle(cornerRadius: 22).stroke(Theme.accent))
                if route == "password" { ProgressView(value: 0.85).tint(Theme.accent) }
            } else if style == "timeline" && i > 0 {
                HStack(alignment: .top) {
                    Rectangle().fill(Theme.surface3).frame(width: 1).overlay(alignment: .top) {
                        Image(systemName: "circle.inset.filled").foregroundStyle(Theme.accent).accessibilityHidden(true)
                    }.padding(.horizontal, 12)
                    Text(line).padding(.bottom, 16)
                }.fixedSize(horizontal: false, vertical: true)
            } else if rows.contains(style) && i > 0 {
                HStack {
                    Image(systemName: style == "timeline" ? "circle.inset.filled" : "circle.fill")
                        .font(.caption2).foregroundStyle(style == "messages" && journey.flags.contains("read") ? Theme.textSecondary : Theme.accent)
                        .accessibilityHidden(true)
                    Text(line)
                }.padding(14).frame(maxWidth: .infinity, alignment: .leading)
                    .background(Theme.surface1, in: RoundedRectangle(cornerRadius: 14))
            } else if style == "space" && i == 1 {
                Text(line).padding(10).foregroundStyle(Theme.accent).background(Theme.accent.opacity(0.1), in: Capsule())
            } else if ["warning", "status", "danger", "clock", "sheet", "options"].contains(style) {
                let tint = style == "danger" ? Theme.danger : style == "warning" ? Theme.warning : Theme.accent
                HStack(alignment: .top, spacing: 12) {
                    Image(systemName: style == "clock" ? "clock" :
                        ["warning", "danger"].contains(style) ? "exclamationmark.triangle" : "checkmark.shield")
                        .foregroundStyle(tint).frame(width: 20).accessibilityHidden(true)
                    Text(line).foregroundStyle(Theme.textSecondary)
                }.frame(maxWidth: .infinity, alignment: .leading).padding(12)
                    .background(tint.opacity(0.08), in: RoundedRectangle(cornerRadius: 20))
            } else {
                Text(line).foregroundStyle(i == 0 ? Theme.text : Theme.textSecondary)
            }
        }
    }

    private var files: [Journey.Choice] { journey.choices.filter { media.contains($0.target) } }

    @ViewBuilder private var gallery: some View {
        if !files.isEmpty {
            HStack(alignment: .top, spacing: 6) {
                ForEach(files, id: \.target) { item in
                    let video = item.target.hasSuffix("Video") || item.target == "video"
                    Button { select(item) } label: {
                        VStack(alignment: .leading, spacing: 0) {
                            JourneyLandscape(video: video).frame(height: 154).overlay(alignment: .bottomTrailing) {
                                if video { Text("▶ 00∶18").font(.caption).padding(5).background(Theme.background) }
                            }
                            Text(item.label).padding(10)
                        }.background(Theme.surface1).clipShape(RoundedRectangle(cornerRadius: 16))
                    }.buttonStyle(.plain).accessibilityIdentifier("go." + item.target)
                }
                if files.count == 1 { Color.clear.frame(height: 1) }
            }
        }
    }

    @ViewBuilder private var controls: some View {
        let choices = journey.choices.filter { !(route == "spaces" && $0.target == "cloud") && (style == "viewer" || !media.contains($0.target)) && !(root && tabs.contains($0.target)) }
        let actions = choices.filter {
            let pinned = (route == "vault" && $0.target == "pick") || (route == "room" && $0.target == "add")
            return !$0.simulation && !(pinned && !typeSize.isAccessibilitySize)
        }
        let demo = choices.filter(\.simulation)
        let row = rows.contains(style)
        if style == "profile" {
            settingsGroup("Két", actions.filter { ["backups", "quota", "reauth"].contains($0.target) })
            settingsGroup("Bảo mật", actions.filter { ["privacy", "devices"].contains($0.target) })
            settingsGroup("Tài khoản", actions.filter { ["inbox", "changeEmail", "delay", "changed", "close"].contains($0.target) })
        } else if !actions.isEmpty {
            VStack(spacing: 4) {
                ForEach(Array(actions.enumerated()), id: \.offset) { index, item in
                    if hasSpace {
                        Button { select(item) } label: {
                            HStack {
                                JourneyLandscape(video: false).frame(width: 64, height: 64).clipShape(RoundedRectangle(cornerRadius: 16))
                                VStack(alignment: .leading) {
                                    Text(item.label).font(.headline)
                                    Text(spaceStatus).foregroundStyle(Theme.accent)
                                }
                                Spacer()
                                Text("M").padding(9).background(Theme.accent, in: Circle()).foregroundStyle(Theme.onAccent)
                                if !journey.flags.isDisjoint(with: ["joined", "received"]) {
                                    Text("A").padding(9).background(Theme.warning, in: Circle()).foregroundStyle(Theme.background)
                                }
                            }.padding(14).background(Theme.surface1, in: RoundedRectangle(cornerRadius: 22))
                        }.buttonStyle(.plain).accessibilityIdentifier("go." + item.target)
                    } else {
                        Button { select(item) } label: {
                            if item.destructive || item.target == "pick" {
                                Label(item.target == "pick" ? "Nhập" : item.label, systemImage: item.destructive ? "trash" : "plus")
                            } else if route == "invite" && item.target == "link" {
                                Label("Chia sẻ lời mời", systemImage: "square.and.arrow.up")
                            } else { Text(item.label) }
                        }
                        .buttonStyle(JourneyButton(primary: index == 0 && !row, danger: item.destructive || route == "immediate",
                                                   row: row, plain: route == "start" && index == 1))
                        .accessibilityIdentifier("go." + item.target)
                    }
                }
            }.padding(["options", "list", "messages", "sheet", "danger"].contains(style) ? 8 : 0)
                .background(rows.contains(style) || ["sheet", "danger"].contains(style) ? Theme.surface1 : Color.clear,
                            in: RoundedRectangle(cornerRadius: 20))
        }
        if !demo.isEmpty {
            Divider().overlay(Theme.surface3)
            Text("Mô phỏng").font(.caption.bold()).foregroundStyle(Theme.warning)
            ForEach(demo, id: \.label) { item in
                Button(item.label) { select(item) }
                    .buttonStyle(JourneyButton(danger: item.destructive, tint: Theme.warning))
                    .accessibilityIdentifier("go." + item.target)
            }
        }
    }

    private func sheetBackdrop(_ source: Journey) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(source.page?.title ?? "").font(.title.bold())
            ForEach(Array(source.paragraphs.prefix(2).enumerated()), id: \.offset) { _, line in
                Text(line).foregroundStyle(Theme.textSecondary)
            }
            JourneyLandscape(video: source.route.hasSuffix("Video")).frame(height: 112)
                .clipShape(RoundedRectangle(cornerRadius: 20))
            if source.route.hasPrefix("import") { ProgressView(value: 0.66).tint(Theme.accent) }
        }.padding(16).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .background(Theme.surface1).blur(radius: 5)
            .overlay(Theme.background.opacity(0.5))
            .clipShape(RoundedRectangle(cornerRadius: 20))
            .accessibilityHidden(true).allowsHitTesting(false)
    }

    private func toolbarIcon(_ name: String, tint: Color = Theme.text) -> some View {
        Image(systemName: name).foregroundStyle(tint).frame(width: 48, height: 48).contentShape(Rectangle())
    }

    private func chip(_ title: String, tint: Color = Theme.accent) -> some View {
        Text(title).font(.caption.weight(.semibold)).padding(.horizontal, 12).padding(.vertical, 4)
            .foregroundStyle(tint).background(tint.opacity(0.12), in: Capsule())
    }

    private var showcase: some View {
        let currentFilter = route == "vault" ? filter : 0
        let indexes = (0..<12).filter { currentFilter == 0 || (($0 % 4 == 1) == (currentFilter == 2)) }
        return VStack(alignment: .leading, spacing: 8) {
            Text("12 mục minh họa" + (files.isEmpty ? "" : "  ·  \(files.count) tệp trong hành trình"))
                .foregroundStyle(Theme.textSecondary)
            if route == "vault" {
                chip(journey.flags.contains("backup") ? "Đã bật sao lưu" : "Chưa sao lưu")
                HStack(spacing: 4) {
                    ForEach(Array(["Tất cả", "Ảnh", "Video"].enumerated()), id: \.offset) { i, name in
                        Button { filter = i } label: {
                            Text(name).font(.caption.weight(.semibold)).frame(maxWidth: .infinity, minHeight: 44)
                                .background(filter == i ? Theme.surface3 : Theme.surface1, in: Capsule())
                        }.buttonStyle(.plain)
                    }
                }.padding(4).background(Theme.surface1, in: Capsule())
            }
            LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 2), count: 3), spacing: 2) {
                ForEach(indexes, id: \.self) { index in
                    let file = files.indices.contains(index) ? files[index] : nil
                    let video = file.map { $0.target.hasSuffix("Video") || $0.target == "video" } ?? (index % 4 == 1)
                    Button {
                        if let file { journey.select(file) } else { sample = index }
                    } label: {
                        JourneyLandscape(video: video, variant: index).aspectRatio(1, contentMode: .fit)
                            .overlay(alignment: .bottomTrailing) {
                                if let file {
                                    Text(file.label.components(separatedBy: " ·").first ?? file.label)
                                        .font(.caption).padding(4).background(Theme.background.opacity(0.8))
                                } else if video {
                                    Text("00∶18").font(.caption.monospacedDigit()).padding(4).background(Theme.background, in: Capsule())
                                }
                            }
                    }.buttonStyle(.plain)
                        .accessibilityLabel(file?.label ?? (video ? "Video mẫu" : "Ảnh mẫu"))
                        .accessibilityIdentifier(file.map { "go." + $0.target } ?? "sample.\(index)")
                }
            }.clipShape(RoundedRectangle(cornerRadius: 20))
        }
    }

    private func settingsGroup(_ heading: String, _ actions: [Journey.Choice]) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(heading).font(.caption.bold()).foregroundStyle(Theme.textSecondary).accessibilityAddTraits(.isHeader)
            VStack(spacing: 0) {
                ForEach(Array(actions.enumerated()), id: \.offset) { index, item in
                    Button { select(item) } label: {
                        HStack(spacing: 8) {
                            Image(systemName: settingsIcon(item.target)).frame(width: 24).accessibilityHidden(true)
                            Text(item.label)
                            Spacer(minLength: 8)
                            if !typeSize.isAccessibilitySize, let value = settingsValue(item.target) {
                                Text(value).font(.caption).foregroundStyle(Theme.textSecondary)
                            }
                        }
                    }.buttonStyle(JourneyButton(danger: item.destructive, row: true))
                        .accessibilityIdentifier("go." + item.target)
                    if index < actions.count - 1 { Divider().overlay(Theme.surface3) }
                }
            }.clipShape(RoundedRectangle(cornerRadius: 20))
        }
    }

    private func settingsValue(_ target: String) -> String? {
        switch target {
        case "backups": journey.flags.contains("backup") ? "Đã bật" : "Đã tắt"
        case "quota": "Miễn phí"
        case "devices": "Máy chính"
        default: nil
        }
    }

    private func settingsIcon(_ target: String) -> String {
        switch target {
        case "backups": "icloud"
        case "privacy", "reauth": "lock"
        case "inbox": "bell"
        case "quota": "chart.bar"
        case "devices": "iphone"
        case "close": "trash"
        default: "envelope"
        }
    }

    private var spaceStatus: String {
        if journey.flags.contains("trashed") { return "24 giờ" }
        if journey.flags.contains("expired") { return "Hết hạn" }
        if journey.flags.contains("online") { return "Cùng online" }
        let timed = journey.flags.contains("timed") || journey.flags.isDisjoint(with: ["owns", "received"])
        return timed ? "24 giờ từ lúc tham gia" : "Tự do"
    }

    private var dock: some View {
        HStack {
            ForEach(Array(tabs.enumerated()), id: \.offset) { i, target in
                let active = route == target
                Button {
                    if !journey.choices.contains(where: { $0.target == target }),
                       let vault = journey.choices.first(where: { $0.target == "vault" }) { journey.select(vault) }
                    if let item = journey.choices.first(where: { $0.target == target }) { journey.select(item) }
                } label: {
                    VStack {
                        Image(systemName: ["square.grid.2x2", "person.2", "gearshape"][i])
                        Text(["Két", "Space", "Cài đặt"][i]).font(.caption.bold())
                    }.frame(maxWidth: .infinity, minHeight: 56)
                }.buttonStyle(.plain)
                    .background(active ? Theme.surface3 : Color.clear, in: RoundedRectangle(cornerRadius: 16))
                    .foregroundStyle(active ? Theme.accent : Theme.textSecondary)
                    .accessibilityAddTraits(active ? .isSelected : [])
                    .accessibilityIdentifier(active ? "selected" : "go." + target)
            }
        }.padding(4).background(Theme.surface1, in: RoundedRectangle(cornerRadius: 22))
    }
}

private struct JourneyButton: ButtonStyle {
    var primary = false
    var danger = false
    var row = false
    var plain = false
    var tint = Theme.text
    var compact = false

    func makeBody(configuration: Configuration) -> some View {
        let fill = danger ? Theme.danger.opacity(0.12) : primary ? Theme.accent : plain ? Color.clear : row ? Theme.surface1 : Theme.surface2
        HStack {
            configuration.label.font(.body.weight(.semibold)).fixedSize(horizontal: false, vertical: true)
                .multilineTextAlignment(row ? .leading : .center)
            if row { Spacer(); Image(systemName: "chevron.right").font(.caption).accessibilityHidden(true) }
        }
        .padding(.horizontal, plain ? 4 : 16).padding(.vertical, 10)
        .frame(maxWidth: plain || compact ? nil : .infinity, minHeight: 50)
        .foregroundStyle(danger ? Theme.danger : primary ? Theme.onAccent : tint)
        .background(fill, in: RoundedRectangle(cornerRadius: 18))
        .opacity(configuration.isPressed ? 0.75 : 1)
    }
}
#endif
