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
#endif
