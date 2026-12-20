import SwiftUI

/// Cổng khóa: trạng thái mặc định mỗi lần mở app. Bản demo chưa có xác thực thật.
struct LockGateView: View {
    let onUnlock: @MainActor () -> Void

    var body: some View {
        VStack(spacing: Theme.Spacing.medium) {
            Spacer()
            Image(systemName: "lock.fill")
                .font(.largeTitle)
                .foregroundStyle(Theme.accent)
                .accessibilityHidden(true)
            Text("home.title")
                .font(.largeTitle.weight(.semibold))
                .foregroundStyle(Theme.text)
                .accessibilityAddTraits(.isHeader)
            Text("lock.heading")
                .font(.title3.weight(.semibold))
                .foregroundStyle(Theme.text)
                .accessibilityAddTraits(.isHeader)
            Text("lock.body")
                .font(.body)
                .foregroundStyle(Theme.textSecondary)
                .multilineTextAlignment(.center)
            PrimaryButton(titleKey: "lock.unlock", action: onUnlock)
                .padding(.top, Theme.Spacing.medium)
            Text("lock.note")
                .font(.footnote)
                .foregroundStyle(Theme.warning)
                .multilineTextAlignment(.center)
            Spacer()
        }
        .padding(Theme.Spacing.large)
    }
}

#Preview {
    LockGateView(onUnlock: {})
        .background(Theme.background)
        .preferredColorScheme(.dark)
}
