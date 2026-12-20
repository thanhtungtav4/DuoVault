import SwiftUI

/// Màn gói & dung lượng (số liệu mẫu). Giá chưa công bố, không có nút mua.
struct QuotaView: View {
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Spacing.medium) {
                VStack(alignment: .leading, spacing: Theme.Spacing.small) {
                    Text(percentText)
                        .font(.headline)
                        .foregroundStyle(Theme.text)
                    usageBar
                    Text(usedText)
                        .font(.subheadline)
                        .foregroundStyle(Theme.textSecondary)
                    // Đối chiếu tổng đã dùng: phần của chủ + phần của thành viên còn lại.
                    Text(usedBreakdownText)
                        .font(.subheadline)
                        .foregroundStyle(Theme.textSecondary)
                }
                .padding(Theme.Spacing.medium)
                .background(Theme.surface1, in: RoundedRectangle(cornerRadius: 16))
                .accessibilityElement(children: .combine)

                VStack(spacing: 0) {
                    InfoRow(
                        titleKey: "quota.total",
                        value: ByteFormatting.gibibytesWithBytes(DemoData.ownedSpaceTotalBytes)
                    )
                    Divider().overlay(Theme.surface3)
                    InfoRow(
                        titleKey: "quota.remaining",
                        value: ByteFormatting.gibibytesWithBytes(DemoData.ownedSpaceRemainingBytes)
                    )
                    Divider().overlay(Theme.surface3)
                    InfoRow(
                        titleKey: "quota.memberCap",
                        value: ByteFormatting.gibibytesWithBytes(DemoData.nonOwnerMemberCapBytes)
                    )
                    Divider().overlay(Theme.surface3)
                    InfoRow(titleKey: "quota.owned", value: ownedText)
                    Divider().overlay(Theme.surface3)
                    InfoRow(titleKey: "quota.joined", value: joinedText)
                    Divider().overlay(Theme.surface3)
                    InfoRow(
                        titleKey: "quota.price",
                        value: String(localized: "quota.price.value")
                    )
                }
                .padding(.horizontal, Theme.Spacing.medium)
                .background(Theme.surface1, in: RoundedRectangle(cornerRadius: 16))

                Text("quota.note")
                    .font(.footnote)
                    .foregroundStyle(Theme.warning)
            }
            .padding(Theme.Spacing.medium)
        }
    }

    /// Thanh dung lượng chỉ là hình minh họa; phần trăm chữ đi kèm mới là thông tin.
    private var usageBar: some View {
        GeometryReader { geometry in
            ZStack(alignment: .leading) {
                Capsule().fill(Theme.surface3)
                Capsule()
                    .fill(Theme.accent)
                    .frame(width: geometry.size.width * usedFraction)
            }
        }
        .frame(height: 8)
        .accessibilityHidden(true)
    }

    private var usedFraction: CGFloat {
        guard DemoData.ownedSpaceTotalBytes > 0 else { return 0 }
        return CGFloat(DemoData.ownedSpaceUsedBytes) / CGFloat(DemoData.ownedSpaceTotalBytes)
    }

    private var percentText: String {
        String(
            format: String(localized: "quota.percent.format"),
            DemoData.ownedSpaceUsedPercent
        )
    }

    private var usedText: String {
        String(
            format: String(localized: "quota.used.format"),
            ByteFormatting.gibibytesWithBytes(DemoData.ownedSpaceUsedBytes)
        )
    }

    private var usedBreakdownText: String {
        String(
            format: String(localized: "quota.used.breakdown.format"),
            ByteFormatting.gibibytes(DemoData.ownedSpaceOwnerUsedBytes),
            ByteFormatting.gibibytes(DemoData.ownedSpaceMembersUsedBytes)
        )
    }

    private var ownedText: String {
        String(
            format: String(localized: "quota.slots.format"),
            Int64(DemoData.ownedSpaceCount),
            Int64(DemoData.ownedSpaceLimit)
        )
    }

    private var joinedText: String {
        String(
            format: String(localized: "quota.slots.format"),
            Int64(DemoData.joinedSpaceCount),
            Int64(DemoData.joinedSpaceLimit)
        )
    }
}
