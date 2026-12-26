import SwiftUI

/// Lớp che đục phủ toàn màn hình.
struct PrivacyCoverView: View {
    let cover: PrivacyCover
    let onAcknowledgeScreenshot: @MainActor () -> Void

    var body: some View {
        ZStack {
            Theme.background.ignoresSafeArea()
            // Cỡ chữ trợ năng lớn: cuộn được để không mất nút xác nhận.
            ViewThatFits(in: .vertical) {
                content
                ScrollView { content }
            }
        }
    }

    private var content: some View {
        VStack(spacing: Theme.Spacing.medium) {
            Image(systemName: "lock.fill")
                .font(.largeTitle)
                .foregroundStyle(Theme.accent)
                .accessibilityHidden(true)
            switch cover {
            case .inactive:
                Text("home.title")
                    .font(.largeTitle.weight(.semibold))
                    .foregroundStyle(Theme.text)
            case .captured:
                message(titleKey: "privacy.captured.title", bodyKey: "privacy.captured.body")
            case .screenshot:
                message(titleKey: "privacy.screenshot.title", bodyKey: "privacy.screenshot.body")
                PrimaryButton(
                    titleKey: "privacy.screenshot.acknowledge",
                    action: onAcknowledgeScreenshot
                )
                .padding(.top, Theme.Spacing.medium)
            }
        }
        .padding(Theme.Spacing.large)
    }

    @ViewBuilder
    private func message(titleKey: LocalizedStringKey, bodyKey: LocalizedStringKey) -> some View {
        Text(titleKey)
            .font(.title3.weight(.semibold))
            .foregroundStyle(Theme.text)
            .multilineTextAlignment(.center)
            .accessibilityAddTraits(.isHeader)
        Text(bodyKey)
            .font(.body)
            .foregroundStyle(Theme.textSecondary)
            .multilineTextAlignment(.center)
    }
}

#Preview {
    PrivacyCoverView(cover: .screenshot, onAcknowledgeScreenshot: {})
        .preferredColorScheme(.dark)
}
