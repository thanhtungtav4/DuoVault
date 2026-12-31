import SwiftUI

/// Cổng khóa: trạng thái mặc định mỗi lần mở app. Bản demo chưa có xác thực thật.
struct LockGateView: View {
    let onUnlock: @MainActor () -> Void
    var onTour: (() -> Void)? = nil
    #if DEBUG && targetEnvironment(simulator)
    var onDevLogin: (@MainActor () -> Void)? = nil
    var onDevVault: (@MainActor () -> Void)? = nil
    #endif

    var body: some View {
        GeometryReader { bounds in
            ScrollView {
                VStack(spacing: Theme.Spacing.medium) {
                    Text("home.title")
                        .font(.headline.weight(.semibold))
                        .foregroundStyle(Theme.accent)
                        .accessibilityAddTraits(.isHeader)
                    Spacer(minLength: Theme.Spacing.small)
                    JourneyDial(symbol: "lock.fill")
                        .accessibilityHidden(true)
                    VStack(spacing: Theme.Spacing.small) {
                        Text("lock.heading")
                            .font(.largeTitle.bold())
                            .foregroundStyle(Theme.text)
                            .accessibilityAddTraits(.isHeader)
                        Text("lock.body")
                            .font(.body)
                            .foregroundStyle(Theme.textSecondary)
                    }
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: .infinity)
                    Spacer(minLength: Theme.Spacing.medium)
                    secondaryActions
                    Text("lock.note")
                        .font(.footnote)
                        .foregroundStyle(Theme.warning)
                        .multilineTextAlignment(.center)
                    PrimaryButton(titleKey: "lock.unlock", action: onUnlock)
                }
                .frame(maxWidth: .infinity, minHeight: max(0, bounds.size.height - 2 * Theme.Spacing.large))
                .padding(Theme.Spacing.large)
            }
        }
    }

    private var secondaryActions: some View {
        VStack(spacing: Theme.Spacing.small) {
            if let onTour {
                secondaryAction("Dữ liệu mẫu · Bắt đầu", symbol: "square.grid.2x2", action: onTour)
            }
            #if DEBUG && targetEnvironment(simulator)
            if let onDevVault {
                secondaryAction("devvault.open", symbol: "lock.shield", action: onDevVault)
            }
            if let onDevLogin {
                secondaryAction("devotp.open", symbol: "envelope", action: onDevLogin)
            }
            #endif
        }
    }

    private func secondaryAction(_ title: LocalizedStringKey, symbol: String,
                                 action: @escaping @MainActor () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: Theme.Spacing.medium) {
                Image(systemName: symbol)
                    .foregroundStyle(Theme.accent)
                    .frame(width: 22)
                    .accessibilityHidden(true)
                Text(title)
                    .font(.body.weight(.semibold))
                    .foregroundStyle(Theme.text)
                    .multilineTextAlignment(.leading)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                Image(systemName: "chevron.right")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(Theme.textSecondary)
                    .accessibilityHidden(true)
            }
            .padding(.horizontal, Theme.Spacing.medium)
            .padding(.vertical, 12)
            .frame(maxWidth: .infinity, minHeight: 48)
            .background(Theme.surface1, in: RoundedRectangle(cornerRadius: 16))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(Text(title))
    }
}

#Preview {
    LockGateView(onUnlock: {}, onTour: {})
        .background(Theme.background)
        .preferredColorScheme(.dark)
}
