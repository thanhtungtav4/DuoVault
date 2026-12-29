#if DEBUG && targetEnvironment(simulator)
import PhotosUI
import SwiftUI

struct DevVaultView: View {
    @ObservedObject var model: DevVaultModel

    var body: some View {
        ZStack {
            Theme.background.ignoresSafeArea()
            VStack(spacing: 0) {
                header
                content.frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            if let viewed = model.viewed {
                DevVaultViewer(model: model, viewed: viewed)
            }
        }
    }

    private var header: some View {
        HStack {
            Text("devvault.title")
                .font(.title2.weight(.semibold))
                .foregroundStyle(Theme.text)
                .accessibilityAddTraits(.isHeader)
            Spacer()
            if model.isBusy {
                ProgressView().accessibilityLabel(Text("devvault.working"))
            }
            Button(action: model.close) {
                Label("common.lock", systemImage: "lock.fill")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(Theme.text)
                    .padding(.horizontal, Theme.Spacing.medium)
                    .frame(minHeight: 44)
                    .background(Theme.surface2, in: Capsule())
            }
            .accessibilityIdentifier("devvault.lock")
        }
        .padding(.horizontal, Theme.Spacing.medium)
        .padding(.vertical, Theme.Spacing.small)
    }

    @ViewBuilder
    private var content: some View {
        switch model.screen {
        case .closed, .opening:
            DevVaultNotice(model: model).padding(Theme.Spacing.large)
        case .unavailable:
            VStack(spacing: Theme.Spacing.medium) {
                DevVaultNotice(model: model)
                PrimaryButton(titleKey: "devvault.open") { Task { await model.open() } }
                    .disabled(model.isBusy)
            }.padding(Theme.Spacing.large)
        case .create:
            DevVaultCreateForm(model: model)
        case .recoveryKey(let key):
            recoveryKey(key)
        case .unlock:
            DevVaultUnlockForm(model: model)
        case .photos:
            DevVaultGrid(model: model)
        }
    }

    private func recoveryKey(_ key: String) -> some View {
        DevVaultForm(titleKey: "devvault.recovery.title", bodyKey: "devvault.recovery.body") {
            Text(verbatim: key)
                .font(.title3.monospaced())
                .foregroundStyle(Theme.accent)
                .padding(Theme.Spacing.medium)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.surface1, in: RoundedRectangle(cornerRadius: 16))
                .accessibilityIdentifier("devvault.recovery.key")
            DevVaultNotice(model: model)
            PrimaryButton(titleKey: "devvault.recovery.done") { Task { await model.recoveryKeySaved() } }
                .disabled(model.isBusy)
        }
    }
}

private struct DevVaultForm<Fields: View>: View {
    let titleKey: LocalizedStringKey
    let bodyKey: LocalizedStringKey
    @ViewBuilder let fields: Fields

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Spacing.medium) {
                Text(titleKey)
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(Theme.text)
                    .accessibilityAddTraits(.isHeader)
                Text(bodyKey)
                    .foregroundStyle(Theme.textSecondary)
                fields
            }
            .padding(Theme.Spacing.large)
        }
        .scrollDismissesKeyboard(.interactively)
    }
}

private struct DevVaultSecretField: View {
    let titleKey: LocalizedStringKey
    let identifier: String
    @Binding var text: String
    @State private var isShown = false

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.small) {
            // Nhãn vẫn còn khi đã gõ, khác với chữ gợi ý trong ô.
            Text(titleKey)
                .font(.footnote)
                .foregroundStyle(Theme.textSecondary)
                .accessibilityHidden(true)
            HStack(spacing: Theme.Spacing.small) {
                SecureField("", text: $text)
                    .textContentType(.none)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .foregroundStyle(Theme.text)
                    .padding(.vertical, Theme.Spacing.medium)
                    .accessibilityLabel(Text(titleKey))
                    .accessibilityIdentifier(identifier)
                Button { isShown.toggle() } label: {
                    Text(isShown ? "devvault.hide" : "devvault.show")
                        .foregroundStyle(Theme.accent)
                        .frame(minWidth: 44, minHeight: 44)
                }
                .accessibilityLabel(Text(isShown ? "devvault.hide" : "devvault.show") + Text(verbatim: " ") + Text(titleKey))
                .accessibilityIdentifier(identifier + ".toggle")
            }
            .padding(.horizontal, Theme.Spacing.medium)
            .background(Theme.surface2, in: RoundedRectangle(cornerRadius: 12))
            // Bàn phím Telex đổi chữ ngay trong ô ("ass" thành "as") mà dấu chấm che mất.
            // Vẫn gõ qua ô bảo mật để bàn phím của bên thứ ba không đọc được.
            if isShown, !text.isEmpty {
                Text(verbatim: text)
                    .font(.body.monospaced())
                    .foregroundStyle(Theme.text)
                    .accessibilityIdentifier(identifier + ".shown")
            }
        }
    }
}

private struct DevVaultCreateForm: View {
    @ObservedObject var model: DevVaultModel
    @State private var password = ""
    @State private var confirmation = ""

    var body: some View {
        DevVaultForm(titleKey: "devvault.create.title", bodyKey: "devvault.create.body") {
            DevVaultSecretField(titleKey: "devvault.password", identifier: "devvault.password", text: $password)
            DevVaultSecretField(titleKey: "devvault.confirm", identifier: "devvault.confirm", text: $confirmation)
            DevVaultNotice(model: model)
            PrimaryButton(titleKey: "devvault.create.action") {
                Task { await model.create(password: password, confirmation: confirmation) }
            }
            .disabled(model.isBusy)
        }
    }
}

private struct DevVaultUnlockForm: View {
    @ObservedObject var model: DevVaultModel
    @State private var secret = ""
    @State private var usesRecoveryKey = false

    var body: some View {
        DevVaultForm(titleKey: "devvault.unlock.title", bodyKey: "devvault.unlock.body") {
            DevVaultSecretField(
                titleKey: usesRecoveryKey ? "devvault.recovery.field" : "devvault.password",
                identifier: "devvault.password", text: $secret
            )
            .id(usesRecoveryKey)
            DevVaultNotice(model: model)
            PrimaryButton(titleKey: "devvault.unlock.action") {
                Task { await model.unlock(secret: secret, isRecoveryKey: usesRecoveryKey) }
            }
            .disabled(model.isBusy)
            Button(usesRecoveryKey ? "devvault.unlock.password" : "devvault.unlock.recovery") {
                usesRecoveryKey.toggle()
                secret = ""
            }
            .foregroundStyle(Theme.accent)
            .frame(maxWidth: .infinity, minHeight: 44)
        }
    }
}

private struct DevVaultNotice: View {
    @ObservedObject var model: DevVaultModel

    var body: some View {
        if let notice = model.notice {
            Text(notice)
                .foregroundStyle(Theme.warning)
                .accessibilityAddTraits(.updatesFrequently)
                .accessibilityIdentifier("devvault.notice")
        }
    }
}

private struct DevVaultGrid: View {
    @ObservedObject var model: DevVaultModel
    @State private var picked: [PhotosPickerItem] = []

    private let columns = Array(repeating: GridItem(.flexible(), spacing: 2), count: 3)

    var body: some View {
        VStack(spacing: 0) {
            DevVaultNotice(model: model)
                .padding(Theme.Spacing.medium)
            if model.photos.isEmpty {
                VStack(spacing: Theme.Spacing.small) {
                    Text("devvault.empty.title")
                        .font(.title3.weight(.semibold))
                        .foregroundStyle(Theme.text)
                    Text("devvault.empty.body")
                        .foregroundStyle(Theme.textSecondary)
                        .multilineTextAlignment(.center)
                }
                .padding(Theme.Spacing.large)
                .frame(maxHeight: .infinity)
            } else {
                ScrollView {
                    if let scan = model.scan {
                        scanSummary(scan)
                    }
                    LazyVGrid(columns: columns, spacing: 2) {
                        ForEach(model.photos, id: \.id, content: tile)
                    }
                }
            }
            actions
        }
        .onChange(of: picked) { items in
            guard !items.isEmpty else { return }
            picked = []
            Task { await model.add(count: items.count) { try? await items[$0].loadTransferable(type: DevVaultPickedPhoto.self)?.content } }
        }
    }

    private func scanSummary(_ scan: ScanProgress) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.small) {
            Group {
                if scan.checking {
                    Text("devvault.scan.checking \(Int(scan.checked)) \(Int(scan.total))")
                } else {
                    Text("devvault.scan.checked \(Int(scan.checked)) \(Int(scan.total))")
                }
            }
            .foregroundStyle(Theme.textSecondary)
            .accessibilityIdentifier("devvault.scan")
            if scan.checking && model.unreadableAtOpen && scan.damaged + scan.missing == 0 {
                Text("devvault.scan.open")
            }
            if scan.damaged > 0 { Text("devvault.scan.damaged \(Int(scan.damaged))") }
            if scan.missing > 0 { Text("devvault.scan.missing \(Int(scan.missing))") }
            if scan.unavailable > 0 { Text("devvault.scan.unavailable \(Int(scan.unavailable))") }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .font(.subheadline)
        .foregroundStyle(Theme.warning)
        .padding(.horizontal, Theme.Spacing.medium)
        .padding(.bottom, Theme.Spacing.small)
    }

    private func tile(_ photo: Photo) -> some View {
        Button { Task { await model.view(photo) } } label: {
            Theme.surface2
                .aspectRatio(1, contentMode: .fit)
                .overlay {
                    if let image = model.thumbnails[photo.id] {
                        Image(uiImage: image).resizable().scaledToFill()
                    } else {
                        Image(systemName: "photo").foregroundStyle(Theme.textTertiary)
                    }
                }
                .clipped()
                .contentShape(Rectangle())
        }
        .accessibilityLabel(Text(verbatim: photo.name))
        .accessibilityIdentifier("devvault.photo")
    }

    private var actions: some View {
        VStack(spacing: Theme.Spacing.small) {
            PhotosPicker(selection: $picked, maxSelectionCount: 20, matching: .images) {
                Text("devvault.add")
                    .font(.body.weight(.semibold))
                    .frame(maxWidth: .infinity, minHeight: 48)
                    .foregroundStyle(Theme.onAccent)
                    .background(Theme.accent, in: Capsule())
            }
            .accessibilityIdentifier("devvault.add")
            Button("devvault.sample") { Task { await model.addSample() } }
                .foregroundStyle(Theme.accent)
                .frame(maxWidth: .infinity, minHeight: 44)
        }
        .disabled(model.isBusy || model.isReadOnly)
        .padding(Theme.Spacing.medium)
        .background(Theme.surface1)
    }
}

private struct DevVaultViewer: View {
    @ObservedObject var model: DevVaultModel
    let viewed: DevVaultModel.Viewed
    @State private var confirmsRemoval = false

    var body: some View {
        VStack(spacing: Theme.Spacing.medium) {
            HStack {
                Button("common.back", action: model.closeViewer)
                    .foregroundStyle(Theme.accent)
                    .frame(minWidth: 44, minHeight: 44)
                    .accessibilityIdentifier("devvault.viewer.back")
                Spacer()
                Button("devvault.remove", role: .destructive) { confirmsRemoval = true }
                    .foregroundStyle(Theme.danger)
                    .frame(minHeight: 44)
                    .disabled(model.isBusy || model.isReadOnly)
            }
            Group {
                if let image = viewed.image {
                    Image(uiImage: image)
                        .resizable()
                        .scaledToFit()
                        .accessibilityLabel(Text(verbatim: viewed.photo.name))
                        .accessibilityIdentifier("devvault.viewer.image")
                } else {
                    ProgressView().accessibilityLabel(Text("devvault.working"))
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            Text("devvault.viewer.detail \(viewed.photo.name) \(ByteCountFormatter.string(fromByteCount: Int64(viewed.photo.byteCount), countStyle: .file))")
                .font(.footnote)
                .foregroundStyle(Theme.textSecondary)
        }
        .padding(Theme.Spacing.medium)
        .background(Theme.background.ignoresSafeArea())
        .confirmationDialog("devvault.remove.title", isPresented: $confirmsRemoval, titleVisibility: .visible) {
            Button("devvault.remove", role: .destructive) { Task { await model.remove(viewed.photo) } }
        }
    }
}
#endif
