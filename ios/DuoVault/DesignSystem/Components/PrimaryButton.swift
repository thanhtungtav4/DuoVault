import SwiftUI

/// Nút hành động chính, vùng chạm cao tối thiểu 48pt, chữ theo Dynamic Type.
struct PrimaryButton: View {
    let titleKey: LocalizedStringKey
    let action: @MainActor () -> Void

    var body: some View {
        Button(action: action) {
            Text(titleKey)
                .font(.body.weight(.semibold))
                .frame(maxWidth: .infinity, minHeight: 48)
        }
        .foregroundStyle(Theme.onAccent)
        .background(Theme.accent, in: Capsule())
    }
}
