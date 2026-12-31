import SwiftUI

/// Khung ứng dụng: cổng khóa, hoặc tab Két/Space/Cài đặt kèm màn chi tiết.
/// Điều hướng hoàn toàn bằng trạng thái của ShellViewModel.
struct ShellView: View {
    @State private var tour = false
    @StateObject private var model: ShellViewModel
    @StateObject private var shield: PrivacyShieldModel
    @Environment(\.scenePhase) private var scenePhase
    #if DEBUG && targetEnvironment(simulator)
    @StateObject private var devLogin = DevOtpViewModel(client: DevOtpClient())
    @StateObject private var devVault = DevVaultModel()
    #endif

    private var containsSensitiveContent: Bool {
        #if DEBUG && targetEnvironment(simulator)
        return !model.state.isLocked || devLogin.isVisible || devVault.isVisible || shield.hasPendingScreenshot
        #else
        return !model.state.isLocked
        #endif
    }

    init(
        model: @autoclosure @escaping () -> ShellViewModel,
        shield: @autoclosure @escaping () -> PrivacyShieldModel
    ) {
        _model = StateObject(wrappedValue: model())
        _shield = StateObject(wrappedValue: shield())
    }

    var body: some View {
        let cover = shield.cover(scenePhase: scenePhase, isUnlocked: containsSensitiveContent)
        ZStack {
            if let cover {
                // Không compose nội dung két phía sau lớp che: không hit-test,
                // accessibility hay ảnh nền còn tồn tại. Không transition mờ.
                PrivacyCoverView(cover: cover, onAcknowledgeScreenshot: shield.acknowledgeScreenshot)
                    .transition(.identity)
            } else {
                shell
                    .transition(.identity)
            }
        }
        .onChange(of: scenePhase) { phase in
            model.scenePhaseChanged(to: phase)
            shield.refreshCaptureState()
            #if DEBUG && targetEnvironment(simulator)
            if phase != .active || shield.isCaptured { devLogin.close() }
            // Như khung két: chỉ khóa khi vào nền, còn lại lớp che đã lo.
            if phase == .background { devVault.close() }
            #endif
        }
        .onReceive(NotificationCenter.default.publisher(for: UIScreen.capturedDidChangeNotification)) { _ in
            shield.refreshCaptureState()
            #if DEBUG && targetEnvironment(simulator)
            if shield.isCaptured { devLogin.close() }
            #endif
        }
        .onReceive(
            NotificationCenter.default.publisher(for: UIApplication.userDidTakeScreenshotNotification)
        ) { _ in
            shield.screenshotTaken(isUnlocked: containsSensitiveContent)
            #if DEBUG && targetEnvironment(simulator)
            devLogin.close()
            #endif
        }
    }

    private var shell: some View {
        ZStack {
            Theme.background.ignoresSafeArea()
            if model.state.isLocked {
                #if DEBUG && targetEnvironment(simulator)
                if devLogin.isVisible {
                    DevOtpView(model: devLogin)
                } else if devVault.isVisible {
                    DevVaultView(model: devVault)
                } else {
                    LockGateView(onUnlock: { tour = false; model.unlockDemo() }, onTour: { tour = true; model.unlockDemo() }, onDevLogin: openDevLogin, onDevVault: openDevVault)
                }
                #else
                LockGateView(onUnlock: { tour = false; model.unlockDemo() }, onTour: { tour = true; model.unlockDemo() })
                #endif
            } else if tour {
                JourneyView(lock: model.lock)
            } else {
                VStack(spacing: 0) {
                    header
                    content
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                    tabBar
                }
            }
        }
    }

    #if DEBUG && targetEnvironment(simulator)
    private func openDevLogin() {
        // Read live capture state before opening even if its notification is late.
        guard model.state.isLocked, shield.cover(scenePhase: scenePhase, isUnlocked: true) == nil else { return }
        devLogin.open()
    }

    private func openDevVault() {
        guard model.state.isLocked, shield.cover(scenePhase: scenePhase, isUnlocked: true) == nil else { return }
        Task { await devVault.open() }
    }
    #endif

    // MARK: - Đầu màn

    private var header: some View {
        HStack(spacing: Theme.Spacing.small) {
            if model.state.detail != .none {
                Button(action: model.closeDetail) {
                    HStack(spacing: 4) {
                        Image(systemName: "chevron.left")
                            .accessibilityHidden(true)
                        Text("common.back")
                    }
                    .font(.body.weight(.semibold))
                    .foregroundStyle(Theme.accent)
                    .frame(minWidth: 44, minHeight: 44)
                    .contentShape(Rectangle())
                }
                .accessibilityLabel(Text("common.back"))
            }
            Text(headerTitleKey)
                .font(.title2.weight(.semibold))
                .foregroundStyle(Theme.text)
                .accessibilityAddTraits(.isHeader)
            Spacer()
            Button(action: model.lock) {
                HStack(spacing: 4) {
                    Image(systemName: "lock.fill")
                        .accessibilityHidden(true)
                    Text("common.lock")
                }
                .font(.body.weight(.semibold))
                .foregroundStyle(Theme.text)
                .padding(.horizontal, Theme.Spacing.medium)
                .frame(minHeight: 44)
                .background(Theme.surface2, in: Capsule())
            }
            .accessibilityLabel(Text("a11y.lock"))
        }
        .padding(.horizontal, Theme.Spacing.medium)
        .padding(.vertical, Theme.Spacing.small)
    }

    private var headerTitleKey: LocalizedStringKey {
        switch model.state.detail {
        case .space: return "space.detail.title"
        case .quota: return "quota.title"
        case .none:
            switch model.state.tab {
            case .vault: return "vault.title"
            case .spaces: return "spaces.title"
            case .settings: return "settings.title"
            }
        }
    }

    // MARK: - Nội dung

    @ViewBuilder
    private var content: some View {
        switch model.state.detail {
        case .space:
            SpaceDetailView(space: DemoData.openableSpace)
        case .quota:
            QuotaView()
        case .none:
            switch model.state.tab {
            case .vault:
                VaultView(model: model)
            case .spaces:
                SpacesView(model: model)
            case .settings:
                SettingsView(model: model)
            }
        }
    }

    // MARK: - Thanh tab (chữ + chỉ báo active, không chỉ dựa vào màu)

    private var tabBar: some View {
        HStack(spacing: 0) {
            tabButton(tab: .vault, titleKey: "tab.vault")
            tabButton(tab: .spaces, titleKey: "tab.spaces")
            tabButton(tab: .settings, titleKey: "tab.settings")
        }
        .padding(.horizontal, Theme.Spacing.small)
        .padding(.vertical, Theme.Spacing.small)
        .background(Theme.surface1)
    }

    private func tabButton(tab: ShellTab, titleKey: LocalizedStringKey) -> some View {
        let isActive = model.state.tab == tab
        return Button {
            model.selectTab(tab)
        } label: {
            VStack(spacing: 4) {
                Capsule()
                    .fill(isActive ? Theme.accent : Color.clear)
                    .frame(width: 24, height: 3)
                    .accessibilityHidden(true)
                Text(titleKey)
                    .font(.body.weight(isActive ? .bold : .regular))
                    .foregroundStyle(isActive ? Theme.accent : Theme.textSecondary)
            }
            .frame(maxWidth: .infinity, minHeight: 52)
            .contentShape(Rectangle())
        }
        // Trait .isSelected đã cho VoiceOver đọc trạng thái chọn; không lặp lại
        // bằng accessibilityValue.
        .accessibilityAddTraits(isActive ? [.isButton, .isSelected] : .isButton)
    }
}

#Preview {
    ShellView(model: ShellViewModel(), shield: PrivacyShieldModel(readIsCaptured: { false }))
        .preferredColorScheme(.dark)
}
