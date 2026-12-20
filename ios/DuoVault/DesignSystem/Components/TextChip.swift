import SwiftUI

/// Nhãn chữ nhỏ (vai trò, trạng thái, loại mục): trạng thái luôn đọc được bằng chữ,
/// không chỉ bằng màu.
struct TextChip: View {
    let titleKey: LocalizedStringKey
    var emphasized: Bool = false

    var body: some View {
        Text(titleKey)
            .font(.caption.weight(.semibold))
            .foregroundStyle(emphasized ? Theme.onAccent : Theme.textSecondary)
            .padding(.horizontal, Theme.Spacing.small)
            .padding(.vertical, 4)
            .background(
                emphasized ? Theme.accent : Theme.surface3,
                in: Capsule()
            )
    }
}
