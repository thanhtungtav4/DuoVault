import SwiftUI

/// Màn rỗng/lỗi dùng chung. Hành động chính là lối thoát duy nhất về nội dung mẫu.
/// Nội dung lỗi không khẳng định dữ liệu trên đám mây còn nguyên.
struct StatePlaceholderView: View {
    let titleKey: LocalizedStringKey
    let bodyKey: LocalizedStringKey
    let actionTitleKey: LocalizedStringKey
    let action: @MainActor () -> Void

    var body: some View {
        VStack(spacing: Theme.Spacing.medium) {
            Text(titleKey)
                .font(.title3.weight(.semibold))
                .foregroundStyle(Theme.text)
                .multilineTextAlignment(.center)
                .accessibilityAddTraits(.isHeader)
            Text(bodyKey)
                .font(.body)
                .foregroundStyle(Theme.textSecondary)
                .multilineTextAlignment(.center)
            PrimaryButton(titleKey: actionTitleKey, action: action)
                .padding(.top, Theme.Spacing.small)
        }
        .frame(maxWidth: .infinity)
        .padding(Theme.Spacing.large)
        .background(Theme.surface1, in: RoundedRectangle(cornerRadius: 16))
    }
}
