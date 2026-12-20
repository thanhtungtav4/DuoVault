import SwiftUI

/// Chi tiết Space rút gọn của bản demo: chỉ đọc, chưa có thao tác thật.
struct SpaceDetailView: View {
    let space: DemoData.DemoSpace

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Spacing.medium) {
                Text(LocalizedStringKey(space.nameKey))
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(Theme.text)
                    .accessibilityAddTraits(.isHeader)
                HStack(spacing: Theme.Spacing.small) {
                    TextChip(
                        titleKey: LocalizedStringKey(space.role.titleKey),
                        emphasized: space.role == .owner
                    )
                    TextChip(titleKey: LocalizedStringKey(space.status.titleKey))
                }
                VStack(spacing: 0) {
                    InfoRow(titleKey: "space.detail.members", value: membersText)
                    Divider().overlay(Theme.surface3)
                    InfoRow(
                        titleKey: "space.detail.storage",
                        value: ByteFormatting.gibibytes(space.yourStorageUsedBytes)
                    )
                    Divider().overlay(Theme.surface3)
                    InfoRow(
                        titleKey: "quota.memberCap",
                        value: ByteFormatting.gibibytesWithBytes(DemoData.nonOwnerMemberCapBytes)
                    )
                }
                .padding(.horizontal, Theme.Spacing.medium)
                .background(Theme.surface1, in: RoundedRectangle(cornerRadius: 16))
                Text("space.detail.note")
                    .font(.footnote)
                    .foregroundStyle(Theme.warning)
            }
            .padding(Theme.Spacing.medium)
        }
    }

    private var membersText: String {
        String(
            format: String(localized: "space.detail.members.format"),
            Int64(space.memberCount)
        )
    }
}
