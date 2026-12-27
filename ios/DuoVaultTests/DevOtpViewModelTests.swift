#if DEBUG && targetEnvironment(simulator)
import Foundation
import XCTest
@testable import DuoVault

private actor ModelOtpTransport: DevOtpTransport {
    private var replies: [DevOtpHttpResponse]
    private var requests: [URLRequest] = []
    private var shouldHold = false
    private var continuation: CheckedContinuation<DevOtpHttpResponse, Never>?
    private var waiter: CheckedContinuation<Void, Never>?
    init(_ replies: [DevOtpHttpResponse]) { self.replies = replies }
    func send(_ request: URLRequest) async throws -> DevOtpHttpResponse {
        requests.append(request)
        if shouldHold {
            shouldHold = false
            return await withCheckedContinuation { pending in
                continuation = pending
                waiter?.resume()
                waiter = nil
            }
        }
        guard !replies.isEmpty else { throw DevOtpClientError.unavailable }
        return replies.removeFirst()
    }
    func recorded() -> [URLRequest] { requests }
    func holdNext() { shouldHold = true }
    func waitForHeld() async {
        if continuation != nil { return }
        await withCheckedContinuation { waiter = $0 }
    }
    func release(_ response: DevOtpHttpResponse) {
        continuation?.resume(returning: response)
        continuation = nil
    }
}

@MainActor
private final class FakeOtpClock { var now = 100.0 }

@MainActor
final class DevOtpViewModelTests: XCTestCase {
    private let reference = String(repeating: "1a", count: 32)
    private let token = String(repeating: "2b", count: 32)
    private func response(_ status: Int, _ json: String = "") -> DevOtpHttpResponse {
        DevOtpHttpResponse(status: status, contentType: "application/json", cacheControl: "no-store", retryAfter: nil, body: Data(json.utf8))
    }
    private var accepted: DevOtpHttpResponse {
        response(202, """
        {"login_request":"\(reference)","expires_in_seconds":600,"resend_after_seconds":60}
        """)
    }
    private var verified: DevOtpHttpResponse {
        response(200, """
        {"session_token":"\(token)","session":{"level":"otp_only","expires_at":1234567890}}
        """)
    }

    func testSessionAndServerConfirmedLogout() async throws {
        let transport = ModelOtpTransport([accepted, verified, response(200,"""
        {"level":"otp_only","expires_at":1234567890,"server_time":1234567880}
        """), response(503), response(204)])
        let model = DevOtpViewModel(client: DevOtpClient(transport: transport))
        XCTAssertEqual(model.phase, .closed)
        model.open()
        model.email = " fake@example.test "
        let request = try XCTUnwrap(model.requestOtp())
        XCTAssertNil(model.requestOtp())
        await request.value
        XCTAssertEqual(model.phase, .code)
        XCTAssertEqual(model.notice, .accepted)
        model.code = "123456"
        try await XCTUnwrap(model.verifyOtp()).value
        XCTAssertEqual(model.phase, .session)
        XCTAssertEqual(model.code, "")
        XCTAssertEqual(model.email, "")
        try await XCTUnwrap(model.refreshStatus()).value
        XCTAssertEqual(model.serverTime, 1234567880)
        try await XCTUnwrap(model.logout()).value
        XCTAssertEqual(model.phase, .session)
        XCTAssertEqual(model.notice, .unavailable)
        try await XCTUnwrap(model.logout()).value
        XCTAssertEqual(model.phase, .email)
        XCTAssertEqual(model.notice, .loggedOut)
        XCTAssertNil(model.sessionExpiresAt)
        let calls = await transport.recorded()
        XCTAssertEqual(calls.map(\.httpMethod), ["POST", "POST", "GET", "DELETE", "DELETE"])
    }

    func testFakeOnlyCooldownAndStableInstallation() async throws {
        let clock = FakeOtpClock()
        let transport = ModelOtpTransport([accepted, accepted])
        let model = DevOtpViewModel(client: DevOtpClient(transport: transport), uptime: { clock.now })
        model.open()
        model.email = "real@example.com"
        XCTAssertNil(model.requestOtp())
        XCTAssertEqual(model.notice, .invalidInput)
        model.email = "fake@example.test"
        try await XCTUnwrap(model.requestOtp()).value
        XCTAssertEqual(model.resendSecondsRemaining, 60)
        clock.now += 59
        XCTAssertNil(model.requestOtp())
        clock.now += 1
        try await XCTUnwrap(model.requestOtp()).value
        let calls = await transport.recorded()
        XCTAssertEqual(calls.count, 2)
        let first = try JSONDecoder().decode([String: String].self, from: XCTUnwrap(calls[0].httpBody))
        let second = try JSONDecoder().decode([String: String].self, from: XCTUnwrap(calls[1].httpBody))
        XCTAssertEqual(first["installation_id"], second["installation_id"])
        XCTAssertEqual(first["email"], "fake@example.test")
    }

    func testCloseInvalidatesLateVerificationAndClearsInput() async throws {
        let transport = ModelOtpTransport([accepted])
        let model = DevOtpViewModel(client: DevOtpClient(transport: transport))
        model.open()
        model.email = "fake@example.test"
        try await XCTUnwrap(model.requestOtp()).value
        await transport.holdNext()
        model.code = "123456"
        let verify = try XCTUnwrap(model.verifyOtp())
        await transport.waitForHeld()
        model.close()
        XCTAssertEqual(model.phase, .closed)
        XCTAssertEqual(model.email, "")
        XCTAssertEqual(model.code, "")
        XCTAssertFalse(model.isBusy)
        model.open()
        await transport.release(verified)
        await verify.value
        XCTAssertEqual(model.phase, .email)
        XCTAssertNil(model.sessionExpiresAt)
        XCTAssertNil(model.refreshStatus())
        XCTAssertNil(model.logout())
        let calls = await transport.recorded()
        XCTAssertEqual(calls.count, 2)
    }

    func testCancelledCurrentOperationDoesNotStayBusyOrAcceptReply() async throws {
        let transport = ModelOtpTransport([])
        let model = DevOtpViewModel(client: DevOtpClient(transport: transport))
        model.open()
        model.email = "fake@example.test"
        await transport.holdNext()
        let request = try XCTUnwrap(model.requestOtp())
        await transport.waitForHeld()
        request.cancel()
        await transport.release(accepted)
        await request.value
        XCTAssertFalse(model.isBusy)
        XCTAssertEqual(model.phase, .email)
        XCTAssertEqual(model.notice, .unavailable)
        XCTAssertNil(model.verifyOtp())
    }

    func testLogoutDenialForgetsLocalSessionWithoutClaimingLogout() async throws {
        let transport = ModelOtpTransport([accepted, verified, response(404)])
        let model = DevOtpViewModel(client: DevOtpClient(transport: transport))
        model.open()
        model.email = "fake@example.test"
        try await XCTUnwrap(model.requestOtp()).value
        model.code = "123456"
        try await XCTUnwrap(model.verifyOtp()).value
        try await XCTUnwrap(model.logout()).value
        XCTAssertEqual(model.phase, .email)
        XCTAssertEqual(model.notice, .sessionUnavailable)
        XCTAssertNil(model.sessionExpiresAt)
        XCTAssertNil(model.refreshStatus())
        XCTAssertNil(model.logout())
    }

    func testStatusDenialForgetsLocalSessionWithoutClaimingLogout() async throws {
        let transport = ModelOtpTransport([accepted, verified, response(404)])
        let model = DevOtpViewModel(client: DevOtpClient(transport: transport))
        model.open()
        model.email = "fake@example.test"
        try await XCTUnwrap(model.requestOtp()).value
        model.code = "123456"
        try await XCTUnwrap(model.verifyOtp()).value
        try await XCTUnwrap(model.refreshStatus()).value
        XCTAssertEqual(model.phase, .email)
        XCTAssertEqual(model.notice, .sessionUnavailable)
        XCTAssertNil(model.sessionExpiresAt)
        XCTAssertNil(model.logout())
    }
}
#endif
