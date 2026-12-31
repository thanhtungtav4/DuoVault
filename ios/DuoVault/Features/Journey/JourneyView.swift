#if DEBUG
import SwiftUI

struct JourneyView: View {
    @State private var journey = Journey()
    @State private var preview = 0
    let lock: () -> Void

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Button("Dữ liệu mẫu") { preview = (preview + 1) % 4 }
                    .foregroundStyle(Theme.warning)
                    .accessibilityHint("Đổi trạng thái trống, đang tải, lỗi hoặc nội dung")
                Spacer()
                Button("Khóa", action: lock).foregroundStyle(Theme.accent)
            }
            .buttonStyle(JourneyButton())
            .padding(.horizontal, 16)
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    Text("DUETVAULT").font(.caption.bold()).tracking(2).foregroundStyle(Theme.accent)
                    Text(journey.page?.title ?? "Không có dữ liệu")
                        .font(.largeTitle.bold()).accessibilityAddTraits(.isHeader)
                        .accessibilityIdentifier("demo." + journey.route)
                    if preview == 0, journey.page != nil {
                        if ["photo", "video", "playing", "spacePhoto", "spaceVideo", "guestPhoto", "guestVideo", "auxPhoto", "auxVideo"].contains(journey.route) {
                            let photo = journey.route == "photo" || journey.route == "spacePhoto" || journey.route == "guestPhoto" || journey.route == "auxPhoto"
                            ZStack {
                                LinearGradient(colors: [Theme.surface3, photo ? Theme.warning : Theme.accent],
                                               startPoint: .topLeading, endPoint: .bottomTrailing)
                                Circle().fill(Theme.text).frame(width: 54).offset(x: -52, y: -36)
                                Ellipse().fill(Theme.surface1.opacity(0.65)).offset(x: 60, y: 110)
                                Ellipse().fill(Theme.surface2).offset(x: -60, y: 140)
                            }
                            .frame(height: 240).clipShape(RoundedRectangle(cornerRadius: 20))
                            .accessibilityHidden(true)
                        }
                        VStack(alignment: .leading, spacing: 14) {
                            ForEach(Array(journey.paragraphs.enumerated()), id: \.offset) { index, part in
                                if index > 0 { Divider().overlay(Theme.surface3) }
                                Text(part)
                                    .font(index == 0 ? .headline : .body)
                                    .foregroundStyle(index == 0 ? Theme.text : Theme.textSecondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            if journey.route.hasPrefix("import") {
                                ProgressView(value: 0.66).tint(Theme.accent)
                            }
                        }
                        .padding(20).frame(maxWidth: .infinity, alignment: .leading)
                        .background(LinearGradient(colors: [Theme.surface2, Theme.surface1],
                                                  startPoint: .topLeading, endPoint: .bottomTrailing),
                                    in: RoundedRectangle(cornerRadius: 20))
                        .padding(.bottom, 12)
                        ForEach(Array(journey.choices.enumerated()), id: \.offset) { index, choice in
                            Button(choice.label) { journey.select(choice) }
                                .buttonStyle(JourneyButton(primary: index == 0))
                                .accessibilityIdentifier("go." + choice.target)
                        }
                    } else {
                        if preview == 2 { ProgressView() }
                        Text(["Thiếu dữ liệu", "Chưa có nội dung", "Đang tải…", "Không thể tải dữ liệu"][preview])
                        Button("Thử lại") { preview = 0 }.buttonStyle(JourneyButton(primary: true))
                    }
                    if journey.canReturn {
                        Button("Quay lại") { preview = 0; journey.back() }.buttonStyle(JourneyButton())
                    }
                }
                .padding(20)
            }
            .id(journey.route)
        }
        .foregroundStyle(Theme.text)
    }
}

private struct JourneyButton: ButtonStyle {
    var primary = false
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.body.weight(.semibold))
            .multilineTextAlignment(.leading)
            .fixedSize(horizontal: false, vertical: true)
            .padding(14).frame(maxWidth: .infinity, minHeight: 52, alignment: .leading)
            .foregroundStyle(primary ? Theme.onAccent : Theme.text)
            .background(primary ? Theme.accent : Theme.surface2, in: RoundedRectangle(cornerRadius: 16))
            .opacity(configuration.isPressed ? 0.7 : 1)
    }
}
#endif
