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
        ScrollView {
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
                if let onTour {
                    Button("Dữ liệu mẫu · Bắt đầu", action: onTour)
                        .buttonStyle(.borderedProminent).tint(Theme.accent).foregroundStyle(Theme.onAccent)
                        .controlSize(.large)
                }
                PrimaryButton(titleKey: "lock.unlock", action: onUnlock)
                    .padding(.top, Theme.Spacing.medium)
                #if DEBUG && targetEnvironment(simulator)
                if let onDevVault {
                    Button("devvault.open", action: onDevVault)
                        .foregroundStyle(Theme.accent)
                        .frame(minHeight: 44)
                }
                if let onDevLogin {
                    Button("devotp.open", action: onDevLogin)
                        .foregroundStyle(Theme.accent)
                        .frame(minHeight: 44)
                }
                #endif
                Text("lock.note")
                    .font(.footnote)
                    .foregroundStyle(Theme.warning)
                    .multilineTextAlignment(.center)
                Spacer()
            }
            .padding(Theme.Spacing.large)
        }
    }
}

#Preview {
    LockGateView(onUnlock: {})
        .background(Theme.background)
        .preferredColorScheme(.dark)
}
