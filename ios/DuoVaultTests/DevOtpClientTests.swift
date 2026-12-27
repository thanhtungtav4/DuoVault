#if DEBUG && targetEnvironment(simulator)
import Foundation
import XCTest
@testable import DuoVault

private actor ScriptedOtpTransport: DevOtpTransport {
    private var responses: [DevOtpHttpResponse]
    private var requests: [URLRequest] = []

    init(_ responses: [DevOtpHttpResponse]) { self.responses = responses }

    func send(_ request: URLRequest) throws -> DevOtpHttpResponse {
        requests.append(request)
        guard !responses.isEmpty else { throw DevOtpClientError.unavailable }
        return responses.removeFirst()
    }

    func recorded() -> [URLRequest] { requests }
}

@MainActor
final class DevOtpClientTests: XCTestCase {
    private let ref = String(repeating: "1a", count: 32)
    private let token = String(repeating: "2b", count: 32)
    private let installationID = UUID()

    private func response(_ status: Int, _ json: String = "", cache: String? = "no-store",
                          retry: String? = nil) -> DevOtpHttpResponse {
        DevOtpHttpResponse(status: status, contentType: "application/json",
                           cacheControl: cache, retryAfter: retry, body: Data(json.utf8))
    }

    private var accepted: DevOtpHttpResponse {
        response(202, """
        {"login_request":"\(ref)","expires_in_seconds":600,"resend_after_seconds":60}
        """)
    }

    private var verified: DevOtpHttpResponse {
        response(200, """
        {"session_token":"\(token)","session":{"level":"otp_only","expires_at":1234567890}}
        """)
    }

    func testExactWireAndServerConfirmedLogout() async throws {
        let transport = ScriptedOtpTransport([
            accepted, verified, response(200, """
            {"level":"otp_only","expires_at":1234567890,"server_time":1234567880}
            """), response(503), response(204)
        ])
        let client = DevOtpClient(transport: transport)
        let login = try await client.request(email: "fake@example.test", installationID: installationID)
        let session = try await client.verify(reference: login.reference, code: "123456", installationID: installationID)
        XCTAssertEqual(login.resendAfterSeconds, 60)
        XCTAssertEqual(session.expiresAt, 1234567890)
        XCTAssertFalse(String(describing: login.reference).contains(ref))
        XCTAssertFalse(String(describing: session.token).contains(token))
        let status = try await client.status(token: session.token)
        XCTAssertEqual(status, DevOtpSessionStatus(expiresAt: 1234567890, serverTime: 1234567880))
        do {
            try await client.logout(token: session.token)
            XCTFail("503 must not report logout")
        } catch let error as DevOtpClientError {
            XCTAssertEqual(error, .unavailable)
        }
        try await client.logout(token: session.token)
        let requests = await transport.recorded()
        XCTAssertEqual(requests.map(\.httpMethod), ["POST", "POST", "GET", "DELETE", "DELETE"])
        XCTAssertEqual(requests.map { $0.url?.path }, [
            "/v1/auth/otp/requests", "/v1/auth/otp/verifications", "/v1/session", "/v1/session", "/v1/session"
        ])
        XCTAssertTrue(requests.allSatisfy { $0.url?.host == "127.0.0.1" && $0.url?.port == 18080 })
        let first = try XCTUnwrap(requests[0].httpBody)
        let request = try JSONDecoder().decode([String: String].self, from: first)
        XCTAssertEqual(request, ["email": "fake@example.test", "installation_id": installationID.uuidString])
        let second = try XCTUnwrap(requests[1].httpBody)
        let verification = try JSONDecoder().decode([String: String].self, from: second)
        XCTAssertEqual(verification, ["login_request": ref, "code": "123456", "installation_id": installationID.uuidString])
        XCTAssertTrue(requests.dropFirst(2).allSatisfy {
            $0.httpBody == nil && $0.value(forHTTPHeaderField: "Authorization") == "Bearer " + token
        })
        XCTAssertTrue(requests.prefix(2).allSatisfy { $0.value(forHTTPHeaderField: "Authorization") == nil })
    }

    func testRejectNonFakeEmailAndInvalidOTPWithoutNetwork() async throws {
        let transport = ScriptedOtpTransport([accepted])
        let client = DevOtpClient(transport: transport)
        for email in ["real@example.com", "fake@example.test.invalid", "@example.test", "a@b@example.test"] {
            do {
                _ = try await client.request(email: email, installationID: installationID)
                XCTFail("non-fake email accepted")
            } catch let error as DevOtpClientError { XCTAssertEqual(error, .invalidInput) }
        }
        let login = try await client.request(email: "fake@example.test", installationID: installationID)
        for code in ["12345", "1234567", "abcdef", "１２３４５６"] {
            do {
                _ = try await client.verify(reference: login.reference, code: code, installationID: installationID)
                XCTFail("invalid code accepted")
            } catch let error as DevOtpClientError { XCTAssertEqual(error, .invalidInput) }
        }
        let calls = await transport.recorded()
        XCTAssertEqual(calls.count, 1)
    }

    func testRejectExtraInvalidOrNonOtpOnlyResponse() async throws {
        let invalid = [
            response(202, """
            {"login_request":"\(ref)","expires_in_seconds":600,"resend_after_seconds":60,"unexpected":true}
            """),
            response(202, """
            {"login_request":"x","expires_in_seconds":600,"resend_after_seconds":60}
            """),
            response(202, """
            {"login_request":"\(ref)","expires_in_seconds":10,"resend_after_seconds":0}
            """),
            response(202, String(repeating: " ", count: 4097)),
            response(202, "{}", cache: nil)
        ]
        for reply in invalid {
            let transport = ScriptedOtpTransport([reply])
            do {
                _ = try await DevOtpClient(transport: transport).request(email: "fake@example.test", installationID: installationID)
                XCTFail("invalid response accepted")
            } catch let error as DevOtpClientError { XCTAssertEqual(error, .invalidResponse) }
        }
        let transport = ScriptedOtpTransport([accepted, response(200, """
        {"session_token":"\(token)","session":{"level":"trusted_device","expires_at":1234567890}}
        """)])
        let client = DevOtpClient(transport: transport)
        let login = try await client.request(email: "fake@example.test", installationID: installationID)
        do {
            _ = try await client.verify(reference: login.reference, code: "123456", installationID: installationID)
            XCTFail("level escalation")
        } catch let error as DevOtpClientError { XCTAssertEqual(error, .invalidResponse) }
    }

    func testRejectOutOfRangeSessionTimestamps() async throws {
        let transport = ScriptedOtpTransport([accepted, response(200, """
        {"session_token":"\(token)","session":{"level":"otp_only","expires_at":9223372036854775807}}
        """), verified, response(200, """
        {"level":"otp_only","expires_at":9223372036854775807,"server_time":1234567880}
        """)])
        let client = DevOtpClient(transport: transport)
        let login = try await client.request(email: "fake@example.test", installationID: installationID)
        do {
            _ = try await client.verify(reference: login.reference, code: "123456", installationID: installationID)
            XCTFail("out-of-range expiry accepted")
        } catch let error as DevOtpClientError { XCTAssertEqual(error, .invalidResponse) }
        let session = try await client.verify(reference: login.reference, code: "123456", installationID: installationID)
        do {
            _ = try await client.status(token: session.token)
            XCTFail("out-of-range status accepted")
        } catch let error as DevOtpClientError { XCTAssertEqual(error, .invalidResponse) }
    }

    func testGenericDenialAndMalformedLogoutFailClosed() async throws {
        let transport = ScriptedOtpTransport([accepted, response(404), verified,
                                               response(204, "unexpected"), response(503, retry: "1")])
        let client = DevOtpClient(transport: transport)
        let login = try await client.request(email: "fake@example.test", installationID: installationID)
        do {
            _ = try await client.verify(reference: login.reference, code: "123456", installationID: installationID)
            XCTFail("denial accepted")
        } catch let error as DevOtpClientError { XCTAssertEqual(error, .denied) }
        let session = try await client.verify(reference: login.reference, code: "123456", installationID: installationID)
        for _ in 0..<2 {
            do {
                try await client.logout(token: session.token)
                XCTFail("invalid logout acknowledged")
            } catch let error as DevOtpClientError { XCTAssertEqual(error, .invalidResponse) }
        }
    }
}
#endif
