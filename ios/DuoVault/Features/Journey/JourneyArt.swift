#if DEBUG
import SwiftUI

struct JourneyDial: View {
    var symbol = "lock.fill"
    var mark: String?
    var progress: Double?

    var body: some View {
        ZStack {
            Circle().fill(RadialGradient(colors: [Theme.accent.opacity(0.2), Theme.background],
                                         center: .center, startRadius: 0, endRadius: 84))
            ForEach(0..<60, id: \.self) { tick in
                let major = tick.isMultiple(of: 5)
                Rectangle().fill(major ? Theme.accent : Theme.text.opacity(0.3))
                    .frame(width: 1, height: major ? 13 : 7)
                    .offset(y: major ? -77 : -80)
                    .rotationEffect(.degrees(Double(tick) * 6))
            }
            Circle().strokeBorder(Theme.accent.opacity(0.3)).background(Theme.surface2, in: Circle()).padding(22)
            if let progress {
                Circle().trim(from: 0, to: progress)
                    .stroke(Theme.accent, style: StrokeStyle(lineWidth: 5, lineCap: .round)).rotationEffect(.degrees(-90))
            }
            if let mark {
                Text(mark).font(.title.bold().monospacedDigit()).minimumScaleFactor(0.5).padding(16)
            } else {
                Image(systemName: symbol).font(.system(size: 38)).accessibilityHidden(true)
            }
        }
        .foregroundStyle(Theme.accent).frame(width: 168, height: 168)
        .padding(.vertical, 16).frame(maxWidth: .infinity)
    }
}

struct JourneyLandscape: View {
    let video: Bool
    var variant = 0

    var body: some View {
        Canvas { context, size in
            let w = size.width
            let h = size.height
            let colors: [UInt32] = [0xE5B970, 0x9BC4BE, 0xB5A4CE, 0xE3C385, 0x85ACCC, 0xCE9187, 0xA9C48E, 0xBBA18A, 0xA2B3C5]
            let sky = [Color(hex: video ? 0x244355 : 0x88565E), Color(hex: colors[variant % colors.count])]
            let drift = CGFloat(variant % 4) * 0.075
            context.fill(Path(CGRect(origin: .zero, size: size)),
                         with: .linearGradient(Gradient(colors: sky + [Theme.surface2]),
                                               startPoint: .zero, endPoint: CGPoint(x: 0, y: h)))
            let radius = min(w, h) * 0.1
            let sun = CGRect(x: w * (0.65 - drift) - radius, y: h * (0.32 + drift) - radius, width: radius * 2, height: radius * 2)
            context.fill(Path(ellipseIn: sun), with: .color(Theme.text.opacity(0.92)))
            for i in 0..<4 {
                let y = (0.43 + CGFloat(i) * 0.12 + drift) * h
                let d = h * (video ? 0.09 : 0.24) * (i.isMultiple(of: 2) ? 1 : -1)
                var path = Path()
                path.move(to: CGPoint(x: 0, y: y))
                path.addCurve(to: CGPoint(x: w, y: y - d * 0.5),
                              control1: CGPoint(x: w * 0.36, y: y - d),
                              control2: CGPoint(x: w * 0.56, y: y + d))
                path.addLine(to: CGPoint(x: w, y: h))
                path.addLine(to: CGPoint(x: 0, y: h))
                path.closeSubpath()
                context.fill(path, with: .color(video ? Color(hex: 0x103342).opacity(0.52) : Theme.background.opacity(0.42)))
            }
        }.accessibilityHidden(true)
    }
}
struct JourneyModeChoices: View {
    let choices: [Journey.Choice]
    let choose: (Journey.Choice) -> Void
    @State private var selected = 0

    var body: some View {
        ForEach(Array(choices.enumerated()), id: \.offset) { index, item in
            Button { selected = index } label: {
                HStack(spacing: 12) {
                    Image(systemName: ["clock", "person.2", "globe"][index]).foregroundStyle(Theme.accent)
                    VStack(alignment: .leading) {
                        Text(item.label).font(.headline)
                        Text(["Hết hạn thì ngừng xem", "Mai duyệt từng phiên", "Bất cứ khi nào có mạng"][index])
                            .font(.subheadline).foregroundStyle(Theme.textSecondary)
                    }
                    Spacer(minLength: 8)
                    Image(systemName: selected == index ? "largecircle.fill.circle" : "circle")
                        .foregroundStyle(selected == index ? Theme.accent : Theme.textSecondary)
                }.padding(12).frame(minHeight: 48)
                    .background(selected == index ? Theme.accent.opacity(0.12) : Theme.surface1, in: RoundedRectangle(cornerRadius: 20))
                    .overlay(RoundedRectangle(cornerRadius: 20).stroke(selected == index ? Theme.accent : Theme.surface3))
            }.buttonStyle(.plain).accessibilityIdentifier("go." + item.target)
                .accessibilityAddTraits(selected == index ? .isSelected : [])
        }
        if selected == 0 {
            Text("24 giờ").font(.caption.bold()).padding(8).foregroundStyle(Theme.accent)
                .background(Theme.accent.opacity(0.12), in: Capsule())
        }
        Spacer(minLength: 12)
        Button("Tiếp tục") { choose(choices[selected]) }
            .font(.body.bold()).frame(maxWidth: .infinity, minHeight: 48)
            .foregroundStyle(Theme.onAccent).background(Theme.accent, in: RoundedRectangle(cornerRadius: 18))
            .buttonStyle(.plain).accessibilityIdentifier("mode.continue")
    }
}
struct JourneyInvitePattern: View {
    var body: some View {
        VStack(spacing: 8) {
            Canvas { context, size in
                let cell = size.width / 29
                for y in 0...28 {
                    for x in 0...28 {
                        let left = x < 7 ? x : x - 22
                        let top = y < 7 ? y : y - 22
                        let finder = (x < 7 && y < 7) || (x >= 22 && y < 7) || (x < 7 && y >= 22)
                        let border = left == 0 || left == 6 || top == 0 || top == 6
                        let middle = (2...4).contains(left) && (2...4).contains(top)
                        let fill = finder ? border || middle : (x * 73 + y * 193 + x * y * 7) % 11 < 5
                        if fill {
                            let box = CGRect(x: CGFloat(x) * cell, y: CGFloat(y) * cell, width: cell * 0.92, height: cell * 0.92)
                            context.fill(Path(box), with: .color(Theme.background))
                        }
                    }
                }
            }.frame(width: 144, height: 144).padding(12)
                .background(Theme.text, in: RoundedRectangle(cornerRadius: 20)).accessibilityHidden(true)
            Text("Mã minh họa, không quét được").font(.caption).foregroundStyle(Theme.warning)
        }.frame(maxWidth: .infinity, alignment: .center).padding(.vertical, 8)
    }
}
#endif
