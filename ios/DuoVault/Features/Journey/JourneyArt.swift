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

    var body: some View {
        Canvas { context, size in
            let w = size.width
            let h = size.height
            let sky = video ? [Color(hex: 0x244355), Theme.accent] : [Color(hex: 0x88565E), Theme.warning]
            context.fill(Path(CGRect(origin: .zero, size: size)),
                         with: .linearGradient(Gradient(colors: sky + [Theme.surface2]),
                                               startPoint: .zero, endPoint: CGPoint(x: 0, y: h)))
            let radius = min(w, h) * 0.1
            let sun = CGRect(x: w * 0.65 - radius, y: h * 0.32 - radius, width: radius * 2, height: radius * 2)
            context.fill(Path(ellipseIn: sun), with: .color(Theme.text.opacity(0.92)))
            for i in 0..<4 {
                let y = (0.46 + CGFloat(i) * 0.12) * h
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
