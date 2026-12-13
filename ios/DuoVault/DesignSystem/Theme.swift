import SwiftUI

/// Token thiết kế lấy từ mockup v2 (design/tools/build_mockup.py, coding-standards §7).
enum Theme {
    static let background = Color(hex: 0x0B0C0E)
    static let surface1 = Color(hex: 0x141619)
    static let surface2 = Color(hex: 0x1B1E22)
    static let surface3 = Color(hex: 0x24282D)

    static let text = Color(hex: 0xF3F2EE)
    static let textSecondary = text.opacity(0.72)
    static let textTertiary = text.opacity(0.56)

    static let accent = Color(hex: 0x6ADBBE)
    static let onAccent = Color(hex: 0x05261E)
    static let warning = Color(hex: 0xE5B970)
    /// Chỉ dùng cho sự cố bảo mật.
    static let danger = Color(hex: 0xFF7A6B)

    enum Spacing {
        static let small: CGFloat = 8
        static let medium: CGFloat = 16
        static let large: CGFloat = 24
        static let extraLarge: CGFloat = 32
    }
}

extension Color {
    init(hex: UInt32) {
        self.init(
            red: Double((hex >> 16) & 0xFF) / 255,
            green: Double((hex >> 8) & 0xFF) / 255,
            blue: Double(hex & 0xFF) / 255
        )
    }
}
