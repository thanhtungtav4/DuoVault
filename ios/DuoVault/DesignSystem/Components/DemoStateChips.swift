import SwiftUI

/// Hai chip Demo để vào trạng thái rỗng/lỗi của tab danh sách.
/// Thoát bằng hành động chính trên màn rỗng/lỗi, không thoát bằng chip.
struct DemoStateChips: View {
    let onShowEmpty: @MainActor () -> Void
    let onShowError: @MainActor () -> Void

    var body: some View {
        HStack(spacing: Theme.Spacing.small) {
            Text("common.demo")
                .font(.caption.weight(.semibold))
                .foregroundStyle(Theme.textTertiary)
                .accessibilityHidden(true)
            chip(titleKey: "demo.chip.empty", action: onShowEmpty)
            chip(titleKey: "demo.chip.error", action: onShowError)
            Spacer()
        }
    }

    private func chip(titleKey: LocalizedStringKey, action: @escaping @MainActor () -> Void) -> some View {
        Button(action: action) {
            Text(titleKey)
                .font(.caption.weight(.semibold))
                .foregroundStyle(Theme.warning)
                .padding(.horizontal, Theme.Spacing.medium)
                .frame(minHeight: 44)
                .background(Theme.surface2, in: Capsule())
                .overlay(Capsule().strokeBorder(Theme.warning.opacity(0.5)))
        }
    }
}
