import SwiftUI

/// Tab Két: lưới ô màu giả, chưa bấm được. Rỗng/lỗi vào bằng chip Demo.
struct VaultView: View {
    @ObservedObject var model: ShellViewModel

    private let columns = [
        GridItem(.flexible(), spacing: Theme.Spacing.medium),
        GridItem(.flexible(), spacing: Theme.Spacing.medium),
    ]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Spacing.medium) {
                DemoStateChips(
                    onShowEmpty: model.showEmptyDemo,
                    onShowError: model.showErrorDemo
                )
                switch model.state.content {
                case .content:
                    Text("vault.note")
                        .font(.footnote)
                        .foregroundStyle(Theme.textSecondary)
                    LazyVGrid(columns: columns, spacing: Theme.Spacing.medium) {
                        ForEach(DemoData.vaultTiles) { tile in
                            tileView(tile)
                        }
                    }
                case .empty:
                    StatePlaceholderView(
                        titleKey: "empty.vault.title",
                        bodyKey: "empty.vault.body",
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

    /// Ô giả không phải nút bấm; loại mục có nhãn chữ đi kèm màu.
    private func tileView(_ tile: DemoData.VaultTile) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.small) {
            RoundedRectangle(cornerRadius: 12)
                .fill(Color(hex: tile.colorHex))
                .frame(height: 84)
                .accessibilityHidden(true)
            Text(tileTitle(tile))
                .font(.body.weight(.semibold))
                .foregroundStyle(Theme.text)
            TextChip(titleKey: LocalizedStringKey(tile.kind.titleKey))
        }
        .padding(Theme.Spacing.small)
        .background(Theme.surface1, in: RoundedRectangle(cornerRadius: 16))
        .accessibilityElement(children: .combine)
    }

    private func tileTitle(_ tile: DemoData.VaultTile) -> String {
        String(format: String(localized: "vault.tile.title.format"), Int64(tile.id))
    }
}
