import SwiftUI

/// Tab Space: thẻ giả kèm chip chữ vai trò/trạng thái.
/// Chỉ thẻ đang hoạt động của chủ sở hữu mới bấm vào chi tiết được.
struct SpacesView: View {
    @ObservedObject var model: ShellViewModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Spacing.medium) {
                DemoStateChips(
                    onShowEmpty: model.showEmptyDemo,
                    onShowError: model.showErrorDemo
                )
                switch model.state.content {
                case .content:
                    Text(slotsText)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Theme.textSecondary)
                    ForEach(DemoData.spaces) { space in
                        spaceCard(space)
                    }
                case .empty:
                    StatePlaceholderView(
                        titleKey: "empty.spaces.title",
                        bodyKey: "empty.spaces.body",
                        actionTitleKey: "empty.action",
                        action: model.restoreDemoContent
                    )
                case .error:
                    StatePlaceholderView(
                        titleKey: "error.title",
                        bodyKey: "error.body",
                        actionTitleKey: "error.action",
                        action: model.restoreDemoContent
                    )
                }
            }
            .padding(Theme.Spacing.medium)
        }
    }

    private var slotsText: String {
        String(
            format: String(localized: "spaces.slots.format"),
            Int64(DemoData.ownedSpaceCount),
            Int64(DemoData.ownedSpaceLimit),
            Int64(DemoData.joinedSpaceCount),
            Int64(DemoData.joinedSpaceLimit)
        )
    }

    @ViewBuilder
    private func spaceCard(_ space: DemoData.DemoSpace) -> some View {
        if space.isOpenable {
            Button(action: model.openSpaceDetail) {
                cardContent(space)
            }
            .accessibilityHint(Text("common.openHint"))
        } else {
            cardContent(space)
                .accessibilityElement(children: .combine)
        }
    }

    private func cardContent(_ space: DemoData.DemoSpace) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.small) {
            HStack(spacing: Theme.Spacing.small) {
                Text(LocalizedStringKey(space.nameKey))
                    .font(.headline)
                    .foregroundStyle(Theme.text)
                Spacer()
                if space.isOpenable {
                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.textTertiary)
                        .accessibilityHidden(true)
                }
            }
            HStack(spacing: Theme.Spacing.small) {
                TextChip(
                    titleKey: LocalizedStringKey(space.role.titleKey),
                    emphasized: space.role == .owner
                )
                TextChip(titleKey: LocalizedStringKey(space.status.titleKey))
            }
            Text(LocalizedStringKey(space.isOpenable ? "space.openable" : "space.notOpenable"))
                .font(.footnote)
                .foregroundStyle(Theme.textSecondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(Theme.Spacing.medium)
        .background(Theme.surface1, in: RoundedRectangle(cornerRadius: 16))
        .contentShape(Rectangle())
    }
}
