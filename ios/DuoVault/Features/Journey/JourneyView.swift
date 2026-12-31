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
    private var root: Bool { tabs.contains(route) }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Button("Dữ liệu mẫu") { preview = (preview + 1) % 4 }
                    .buttonStyle(JourneyButton(plain: true, tint: Theme.warning))
                    .accessibilityHint("Đổi trạng thái trống, đang tải, lỗi hoặc nội dung")
                Spacer()
                Button("Khóa", action: lock).buttonStyle(JourneyButton(plain: true, tint: Theme.accent))
            }
            .padding(.horizontal, 20)
            GeometryReader { bounds in
                ScrollView {
                    VStack(alignment: .leading, spacing: 10) {
                        if preview == 0 {
                            if style == "sheet" {
                                if route.hasPrefix("add") {
                                    JourneyLandscape(video: route == "addVideo").frame(height: 208)
                                        .clipShape(RoundedRectangle(cornerRadius: 22))
                                }
                                Spacer()
                                Capsule().fill(Theme.surface3).frame(width: 48, height: 4).frame(maxWidth: .infinity)
                            }
                            if style == "dial" { JourneyDial(symbol: route == "bio" ? "faceid" : "lock.fill") }
                        }
                        Text(journey.page?.title ?? "Không có dữ liệu")
                            .font(.largeTitle.bold()).accessibilityAddTraits(.isHeader)
                            .accessibilityIdentifier("demo." + route)
                        if preview == 0, journey.page != nil {
                            illustration(height: bounds.size.height)
                            paragraphs
                            gallery
                            if !["profile", "list", "options", "sheet", "messages"].contains(style) { Spacer() }
                            controls
                        } else {
                            if preview == 2 { ProgressView(value: 0.5) }
                            Text(["Thiếu dữ liệu", "Chưa có nội dung", "Đang tải…", "Không thể tải dữ liệu"][preview])
                            Button("Thử lại") { preview = 0 }.buttonStyle(JourneyButton(primary: true))
                        }
                        if journey.canReturn && !root {
                            Button("Quay lại") { preview = 0; journey.back() }
                                .buttonStyle(JourneyButton(plain: true)).frame(maxWidth: .infinity)
                        }
                        if preview == 0 && root {
                            if style == "profile" { Spacer() }
                            dock
                        }
                    }
                    .frame(maxWidth: .infinity, minHeight: max(0, bounds.size.height - 16), alignment: .topLeading)
                    .padding(.horizontal, 20).padding(.vertical, 8)
                }
                .id(route + String(preview))
            }
        }
        .foregroundStyle(Theme.text)
    }

    @ViewBuilder private func illustration(height: CGFloat) -> some View {
        switch style {
        case "viewer":
            let video = route.hasSuffix("Video") || ["video", "playing"].contains(route)
            JourneyLandscape(video: video).frame(height: max(260, height - 290)).padding(.horizontal, -20)
            if video { ProgressView(value: route == "playing" ? 0.5 : 0).tint(Theme.accent) }
        case "progress":
            if route == "restore" { JourneyDial(symbol: "arrow.clockwise") }
            else { JourneyDial(mark: "66%", progress: 0.66) }
        case "quota":
            let full = !journey.flags.isDisjoint(with: ["owns", "trashed"])
            JourneyDial(mark: full ? "1/1" : "0/1", progress: full ? 1 : 0)
        case "danger", "warning", "invite", "status":
            let tint = style == "danger" ? Theme.danger : style == "warning" ? Theme.warning : Theme.accent
            let symbol = style == "invite" ? "link" : style == "status" ? "info.circle" : "exclamationmark.triangle"
            Image(systemName: symbol).font(.largeTitle).foregroundStyle(tint)
                .padding(16).background(tint.opacity(0.12), in: RoundedRectangle(cornerRadius: 22)).accessibilityHidden(true)
        case "clock":
            Text(["succession": "7 ngày", "delay": "72:00:00", "timedOut": "00:00:00"][route] ?? "24:00:00")
                .font(.largeTitle.monospacedDigit()).foregroundStyle(Theme.warning)
        case "spaces":
            if journey.choices.contains(where: { $0.target == "cloud" }) { JourneyDial(symbol: "person.2") }
        case "grid":
            if route == "vault" && files.isEmpty { JourneyDial(symbol: "photo.on.rectangle") }
        case "space", "profile":
            let alone = route == "inherited"
            let partner = !journey.flags.isDisjoint(with: ["joined", "invited", "received"])
            HStack {
                Text(alone ? "A" : "M").padding(10).background(Theme.accent, in: Circle()).foregroundStyle(Theme.onAccent)
                if style == "space" {
                    Text(alone || !partner ? "+" : "A").padding(10).background(Theme.warning, in: Circle()).foregroundStyle(Theme.background)
                }
                Text(journey.paragraphs.first ?? "").font(.headline)
            }
            .padding(14).frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.surface1, in: RoundedRectangle(cornerRadius: 22))
        default: EmptyView()
        }
    }

    private func cells(_ values: [String]) -> some View {
        let columns = typeSize >= .xxLarge ? 2 : values.count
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
            } else if style == "words" && (1...2).contains(i) {
                cells(line.components(separatedBy: "·").map { $0.trimmingCharacters(in: .whitespaces) })
            } else if style == "digits" && i == 0 {
                Text(String(line.prefix { $0 != "•" })).foregroundStyle(Theme.textSecondary)
                cells(line.filter(\.isNumber).map(String.init))
            } else if style == "code" && i == 1 {
                Text(line.replacingOccurrences(of: " ", with: "")).font(.largeTitle.bold().monospaced())
                    .foregroundStyle(Theme.accent).padding(.vertical, 24)
            } else if style == "field" && i == 0 && ["email", "password", "changeEmail"].contains(route) {
                Text(line).padding(16).frame(maxWidth: .infinity, alignment: .leading)
                    .overlay(RoundedRectangle(cornerRadius: 22).stroke(Theme.accent))
                if route == "password" { ProgressView(value: 0.85).tint(Theme.accent) }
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
                    Button { journey.select(item) } label: {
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
        let choices = journey.choices.filter { !media.contains($0.target) && !(root && tabs.contains($0.target)) }
        let actions = choices.filter { !$0.simulation }
        let demo = choices.filter(\.simulation)
        let row = rows.contains(style)
        ForEach(Array(actions.enumerated()), id: \.offset) { index, item in
            if style == "spaces" && item.target != "cloud" {
                JourneyLandscape(video: false).frame(height: 112).clipShape(RoundedRectangle(cornerRadius: 22))
            }
            Button(item.label) { journey.select(item) }
                .buttonStyle(JourneyButton(primary: index == 0 && !row, danger: item.destructive || route == "immediate", row: row))
                .accessibilityIdentifier("go." + item.target)
        }
        if !demo.isEmpty {
            Divider().overlay(Theme.surface3)
            Text("Mô phỏng").font(.caption.bold()).foregroundStyle(Theme.warning)
            ForEach(demo, id: \.label) { item in
                Button(item.label) { journey.select(item) }
                    .buttonStyle(JourneyButton(danger: item.destructive, tint: Theme.warning))
                    .accessibilityIdentifier("go." + item.target)
            }
        }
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
                }.buttonStyle(.plain).disabled(active)
                    .foregroundStyle(active ? Theme.accent : Theme.textSecondary)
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

    func makeBody(configuration: Configuration) -> some View {
        let fill = danger ? Theme.danger.opacity(0.12) : primary ? Theme.accent : plain ? Color.clear : row ? Theme.surface1 : Theme.surface2
        HStack {
            configuration.label.font(.body.weight(.semibold)).fixedSize(horizontal: false, vertical: true)
                .multilineTextAlignment(row ? .leading : .center)
            if row { Spacer(); Image(systemName: "chevron.right").font(.caption).accessibilityHidden(true) }
        }
        .padding(.horizontal, plain ? 4 : 16).padding(.vertical, 10)
        .frame(maxWidth: plain ? nil : .infinity, minHeight: 50)
        .foregroundStyle(danger ? Theme.danger : primary ? Theme.onAccent : tint)
        .background(fill, in: RoundedRectangle(cornerRadius: 18))
        .opacity(configuration.isPressed ? 0.75 : 1)
    }
}
#endif
