import SwiftUI

/// Tab Cài đặt tĩnh của bản demo: không công tắc Face ID/sinh trắc học.
/// Chỉ hàng Gói & dung lượng bấm được, dẫn sang màn dung lượng.
struct SettingsView: View {
    @ObservedObject var model: ShellViewModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Spacing.medium) {
                VStack(spacing: 0) {
                    InfoRow(
                        titleKey: "settings.account",
                        value: String(localized: "settings.account.value")
                    )
                    Divider().overlay(Theme.surface3)
                    InfoRow(
                        titleKey: "settings.biometric",
                        value: String(localized: "settings.biometric.value")
                    )
                    Divider().overlay(Theme.surface3)
                    InfoRow(
                        titleKey: "settings.plan",
                        value: ByteFormatting.gibibytes(DemoData.ownedSpaceTotalBytes),
                        action: model.openQuota
                    )
                    Divider().overlay(Theme.surface3)
                    InfoRow(titleKey: "settings.version", value: versionText)
                }
                .padding(.horizontal, Theme.Spacing.medium)
                .background(Theme.surface1, in: RoundedRectangle(cornerRadius: 16))
                Text("settings.note")
                    .font(.footnote)
                    .foregroundStyle(Theme.textSecondary)
            }
            .padding(Theme.Spacing.medium)
        }
    }

    /// Phiên bản đọc từ bundle đã cài; không khai báo thì hiện chưa rõ.
    private var versionText: String {
        AppVersion.bundleVersion ?? String(localized: "settings.version.unknown")
    }
}
