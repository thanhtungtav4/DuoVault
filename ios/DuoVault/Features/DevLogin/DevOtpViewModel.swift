#if DEBUG && targetEnvironment(simulator)
import Combine
import Foundation

/// Local simulator-only session state. It has no connection to ShellViewModel,
/// trusted device state or vault data. No credential persistence.
@MainActor
final class DevOtpViewModel: ObservableObject {
    enum Phase: Equatable { case closed, email, code, session }
    enum Notice: Equatable { case accepted, invalidInput, denied, unavailable, loggedOut, sessionUnavailable }

    @Published private(set) var phase: Phase = .closed
    @Published private(set) var notice: Notice?
    @Published private(set) var isBusy = false
    @Published var email = ""
    @Published var code = ""
    @Published private(set) var sessionExpiresAt: Int64?
    @Published private(set) var serverTime: Int64?

    private let client: DevOtpClient
    private let uptime: @MainActor () -> TimeInterval
    // Stable for this model/process; not a trusted device identity or persisted token.
    private let installationID = UUID()
    private var reference: DevOtpReference?
    private var token: DevOtpToken?
    private var resendDeadline: TimeInterval = 0
    private var generation = UUID()
    private var operation: Task<Void, Never>?

    init(client: DevOtpClient, uptime: @escaping @MainActor () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) {
        self.client = client
        self.uptime = uptime
    }

    var isVisible: Bool { phase != .closed }
    var resendSecondsRemaining: Int { max(0, Int(ceil(resendDeadline - uptime()))) }

    func open() {
        guard phase == .closed else { return }
        clear()
        phase = .email
    }

    /// Closing/losing privacy forgets local credentials, never claims server logout.
    /// A verify whose reply is lost may have issued an orphan session (ADR-0014).
    func close() {
        clear()
        phase = .closed
    }

    @discardableResult
    func requestOtp() -> Task<Void, Never>? {
        guard !isBusy, (phase == .email || phase == .code), resendSecondsRemaining == 0 else { return nil }
        let address = email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard DevOtpClient.acceptsEmail(address) else { notice = .invalidInput; return nil }
        email = address
        code = ""
        let id = installationID
        // The server is authoritative and may have counted a failed/lost response.
        // Throttle the UI locally even if the request times out; never auto resend.
        resendDeadline = uptime() + 60
        return start({ [client] in try await client.request(email: address, installationID: id) }) { model, result in
            model.reference = result.reference
            model.resendDeadline = model.uptime() + TimeInterval(result.resendAfterSeconds)
            model.phase = .code
            model.notice = .accepted
        }
    }

    @discardableResult
    func verifyOtp() -> Task<Void, Never>? {
        guard phase == .code, !isBusy, let reference else { return nil }
        let value = code
        code = ""
        let id = installationID
        return start({ [client] in try await client.verify(reference: reference, code: value, installationID: id) }) { model, result in
            model.reference = nil
            model.email = ""
            model.token = result.token
            model.sessionExpiresAt = result.expiresAt
            model.serverTime = nil
            model.phase = .session
        }
    }

    @discardableResult
    func refreshStatus() -> Task<Void, Never>? {
        guard phase == .session, !isBusy, let token else { return nil }
        return start({ [client] in try await client.status(token: token) }, onDenied: { $0.forgetUnavailable() }) { model, result in
            model.sessionExpiresAt = result.expiresAt
            model.serverTime = result.serverTime
        }
    }

    @discardableResult
    func logout() -> Task<Void, Never>? {
        guard phase == .session, !isBusy, let token else { return nil }
        return start({ [client] in try await client.logout(token: token) }, onDenied: { $0.forgetUnavailable() }) { model, _ in
            // Only confirmed 204 means logout; 503/transport errors keep session.
            model.clear()
            model.phase = .email
            model.notice = .loggedOut
        }
    }

    private func forgetUnavailable() {
        clear()
        phase = .email
        notice = .sessionUnavailable
    }

    private func clear() {
        generation = UUID()
        operation?.cancel()
        operation = nil
        isBusy = false
        email = ""
        code = ""
        reference = nil
        token = nil
        notice = nil
        resendDeadline = 0
        sessionExpiresAt = nil
        serverTime = nil
    }

    @discardableResult
    private func start<T: Sendable>(
        _ action: @escaping @Sendable () async throws -> T,
        onDenied: (@MainActor (DevOtpViewModel) -> Void)? = nil,
        apply: @escaping @MainActor (DevOtpViewModel, T) -> Void
    ) -> Task<Void, Never> {
        let ticket = UUID()
        generation = ticket
        isBusy = true
        notice = nil
        let task = Task { [weak self] in
            do {
                let result = try await action()
                guard let self, self.generation == ticket else { return }
                self.operation = nil
                self.isBusy = false
                guard !Task.isCancelled else { self.notice = .unavailable; return }
                apply(self, result)
            } catch {
                guard let self, self.generation == ticket else { return }
                self.operation = nil
                self.isBusy = false
                guard !Task.isCancelled else { self.notice = .unavailable; return }
                switch error as? DevOtpClientError {
                case .invalidInput: self.notice = .invalidInput
                case .denied:
                    if let onDenied { onDenied(self) } else { self.notice = .denied }
                default: self.notice = .unavailable
                }
            }
        }
        operation = task
        return task
    }
}
#endif
