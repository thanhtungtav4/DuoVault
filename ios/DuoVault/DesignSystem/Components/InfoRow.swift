import SwiftUI

/// Hàng thông tin tĩnh (nhãn trái, giá trị phải) cho Cài đặt/chi tiết/dung lượng.
/// Hàng bấm được truyền `action`; hàng tĩnh không có nút bấm và không có công tắc.
struct InfoRow: View {
    let titleKey: LocalizedStringKey
    let value: String
    var action: (@MainActor () -> Void)? = nil

    var body: some View {
        if let action {
            Button(action: action) { rowContent(showsChevron: true) }
                .accessibilityHint(Text("common.openHint"))
        } else {
            rowContent(showsChevron: false)
                .accessibilityElement(children: .combine)
        }
    }

    private func rowContent(showsChevron: Bool) -> some View {
        HStack(spacing: Theme.Spacing.medium) {
            Text(titleKey)
                .font(.body)
                .foregroundStyle(Theme.text)
            Spacer()
            Text(value)
                .font(.body)
                .foregroundStyle(Theme.textSecondary)
                .multilineTextAlignment(.trailing)
            if showsChevron {
                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.textTertiary)
                    .accessibilityHidden(true)
            }
        }
        .frame(minHeight: 48)
        .contentShape(Rectangle())
    }
}
