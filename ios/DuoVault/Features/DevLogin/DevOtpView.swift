#if DEBUG && targetEnvironment(simulator)
import SwiftUI

/// This screen is a separate dev-only flow. It cannot change vault lock state.
struct DevOtpView: View {
    @ObservedObject var model: DevOtpViewModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Spacing.medium) {
                Button("devotp.close") { model.close() }
                    .foregroundStyle(Theme.accent)
                    .frame(minHeight: 44)
                Text("devotp.title")
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(Theme.text)
                    .accessibilityAddTraits(.isHeader)
                Text("devotp.note")
                    .font(.body)
                    .foregroundStyle(Theme.textSecondary)
                switch model.phase {
                case .closed: EmptyView()
                case .email: emailForm
                case .code: codeForm
                case .session: sessionForm
                }
                if model.isBusy { ProgressView().accessibilityLabel(Text("devotp.working")) }
                if let notice = model.notice, notice != .accepted {
                    Text(noticeKey(notice))
                        .foregroundStyle(Theme.textSecondary)
                        .accessibilityAddTraits(.updatesFrequently)
                }
            }
            .padding(Theme.Spacing.large)
            .frame(maxWidth: 560, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .center)
        }
        .scrollDismissesKeyboard(.interactively)
        .background(Theme.background)
    }

    private var emailForm: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.small) {
            TextField("devotp.email", text: $model.email)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(.emailAddress)
                .textContentType(.none)
                .padding(Theme.Spacing.medium)
                .background(Theme.surface2, in: RoundedRectangle(cornerRadius: 12))
                .disabled(model.isBusy)
            requestButton(title: "devotp.request")
        }
    }

    private var codeForm: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.small) {
            Text("devotp.generic")
                .foregroundStyle(Theme.textSecondary)
            SecureField("devotp.code", text: $model.code)
                .keyboardType(.numberPad)
                .textContentType(.oneTimeCode)
                .padding(Theme.Spacing.medium)
                .background(Theme.surface2, in: RoundedRectangle(cornerRadius: 12))
                .disabled(model.isBusy)
            PrimaryButton(titleKey: "devotp.verify") { model.verifyOtp() }
                .disabled(model.isBusy)
            requestButton(title: "devotp.resend")
        }
    }

    private func requestButton(title: LocalizedStringKey) -> some View {
        TimelineView(.periodic(from: .now, by: 1)) { _ in
            VStack(alignment: .leading, spacing: Theme.Spacing.small) {
                PrimaryButton(titleKey: title) { model.requestOtp() }
                    .disabled(model.isBusy || model.resendSecondsRemaining > 0)
                if model.resendSecondsRemaining > 0 {
                    Text("devotp.wait \(model.resendSecondsRemaining)")
                        .font(.footnote)
                        .foregroundStyle(Theme.textSecondary)
                }
            }
        }
    }

    private var sessionForm: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.small) {
            Text("devotp.session")
                .font(.headline)
                .foregroundStyle(Theme.accent)
            Text("devotp.locked")
                .foregroundStyle(Theme.textSecondary)
            if let expiry = model.sessionExpiresAt {
                Text("devotp.expires")
                Text(Date(timeIntervalSince1970: TimeInterval(expiry)), style: .date)
                Text(Date(timeIntervalSince1970: TimeInterval(expiry)), style: .time)
            }
            if let checked = model.serverTime {
                Text("devotp.checked")
                    .foregroundStyle(Theme.textSecondary)
                Text(Date(timeIntervalSince1970: TimeInterval(checked)), style: .time)
                    .foregroundStyle(Theme.textSecondary)
            }
            PrimaryButton(titleKey: "devotp.status") { model.refreshStatus() }
                .disabled(model.isBusy)
            PrimaryButton(titleKey: "devotp.logout") { model.logout() }
                .disabled(model.isBusy)
        }
    }

    private func noticeKey(_ notice: DevOtpViewModel.Notice) -> LocalizedStringKey {
        switch notice {
        case .accepted: return "devotp.generic"
        case .invalidInput: return "devotp.invalid"
        case .denied: return "devotp.denied"
        case .unavailable: return "devotp.unavailable"
        case .loggedOut: return "devotp.loggedout"
        case .sessionUnavailable: return "devotp.sessionunavailable"
        }
    }
}
#endif
