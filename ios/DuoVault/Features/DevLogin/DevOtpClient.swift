#if DEBUG && targetEnvironment(simulator)
import Foundation

// A disposable simulator client, not a production authentication/storage
// implementation. No adjustable destination, redirects, persistence or retries.
enum DevOtpClientError: Error, Equatable, Sendable {
    case invalidInput
    case denied
    case unavailable
    case invalidResponse
}

struct DevOtpReference: Sendable, CustomDebugStringConvertible, CustomStringConvertible {
    fileprivate let value: String
    var debugDescription: String { "DevOtpReference(<redacted>)" }
    var description: String { debugDescription }
}

struct DevOtpToken: Sendable, CustomDebugStringConvertible, CustomStringConvertible {
    fileprivate let value: String
    var debugDescription: String { "DevOtpToken(<redacted>)" }
    var description: String { debugDescription }
}

struct DevOtpAccepted: Sendable {
    let reference: DevOtpReference
    let expiresInSeconds: Int
    let resendAfterSeconds: Int
}

struct DevOtpSession: Sendable {
    let token: DevOtpToken
    let expiresAt: Int64
}

struct DevOtpSessionStatus: Equatable, Sendable {
    let expiresAt: Int64
    let serverTime: Int64
}

// Only this feature handles opaque response bytes; Swift/Foundation's
// internal String/Data copies are not guaranteed zeroizable.
struct DevOtpHttpResponse: Sendable {
    let status: Int
    let contentType: String?
    let cacheControl: String?
    let retryAfter: String?
    let body: Data
}

protocol DevOtpTransport: Sendable {
    func send(_ request: URLRequest) async throws -> DevOtpHttpResponse
}

private final class RejectRedirects: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(
        _ session: URLSession, task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

struct DevOtpLoopbackTransport: DevOtpTransport {
    func send(_ request: URLRequest) async throws -> DevOtpHttpResponse {
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.httpCookieStorage = nil
        config.urlCredentialStorage = nil
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.timeoutIntervalForRequest = 10
        config.timeoutIntervalForResource = 15
        let session = URLSession(configuration: config, delegate: RejectRedirects(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let (bytes, response) = try await session.bytes(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw DevOtpClientError.invalidResponse
        }
        var body = Data()
        for try await byte in bytes {
            guard body.count < 4096 else { throw DevOtpClientError.invalidResponse }
            body.append(byte)
        }
        return DevOtpHttpResponse(
            status: http.statusCode,
            contentType: http.value(forHTTPHeaderField: "Content-Type"),
            cacheControl: http.value(forHTTPHeaderField: "Cache-Control"),
            retryAfter: http.value(forHTTPHeaderField: "Retry-After"), body: body
        )
    }
}

struct DevOtpClient: Sendable {
    private let transport: any DevOtpTransport

    init() { transport = DevOtpLoopbackTransport() }
    // Injection for deterministic contract tests; the URL remains fixed.
    init(transport: any DevOtpTransport) { self.transport = transport }

    func request(email: String, installationID: UUID) async throws -> DevOtpAccepted {
        guard Self.acceptsEmail(email) else { throw DevOtpClientError.invalidInput }
        let response = try await call("POST", "/v1/auth/otp/requests", json: [
            "email": email, "installation_id": installationID.uuidString
        ], cap: 1024)
        let wire: AcceptedWire = try decode(response, status: 202, keys: [
            "login_request", "expires_in_seconds", "resend_after_seconds"
        ])
        guard Self.opaque(wire.login_request), wire.expires_in_seconds == 600,
              wire.resend_after_seconds == 60 else { throw DevOtpClientError.invalidResponse }
        return DevOtpAccepted(reference: DevOtpReference(value: wire.login_request),
                              expiresInSeconds: wire.expires_in_seconds,
                              resendAfterSeconds: wire.resend_after_seconds)
    }

    static func acceptsEmail(_ email: String) -> Bool {
        let parts = email.split(separator: "@", omittingEmptySubsequences: false)
        return email.utf8.count <= 254 && parts.count == 2 && !parts[0].isEmpty &&
            parts[1].lowercased() == "example.test" && email.utf8.allSatisfy { (33...126).contains($0) }
    }

    func verify(reference: DevOtpReference, code: String, installationID: UUID) async throws -> DevOtpSession {
        guard code.utf8.count == 6, code.utf8.allSatisfy({ (48...57).contains($0) }) else {
            throw DevOtpClientError.invalidInput
        }
        let response = try await call("POST", "/v1/auth/otp/verifications", json: [
            "login_request": reference.value, "code": code, "installation_id": installationID.uuidString
        ], cap: 512)
        let wire: VerifiedWire = try decode(response, status: 200, keys: ["session_token", "session"])
        guard let root = try? JSONSerialization.jsonObject(with: response.body) as? [String: Any],
              let session = root["session"] as? [String: Any],
              Set(session.keys) == ["level", "expires_at"],
              Self.opaque(wire.session_token), wire.session.level == "otp_only",
              Self.validEpoch(wire.session.expires_at) else {
            throw DevOtpClientError.invalidResponse
        }
        return DevOtpSession(token: DevOtpToken(value: wire.session_token), expiresAt: wire.session.expires_at)
    }

    func status(token: DevOtpToken) async throws -> DevOtpSessionStatus {
        let response = try await call("GET", "/v1/session", token: token)
        let wire: StatusWire = try decode(response, status: 200, keys: ["level", "expires_at", "server_time"])
        guard wire.level == "otp_only", Self.validEpoch(wire.server_time), Self.validEpoch(wire.expires_at),
              wire.expires_at > wire.server_time else {
            throw DevOtpClientError.invalidResponse
        }
        return DevOtpSessionStatus(expiresAt: wire.expires_at, serverTime: wire.server_time)
    }

    func logout(token: DevOtpToken) async throws {
        let response = try await call("DELETE", "/v1/session", token: token)
        try check(response, status: 204)
        guard response.body.isEmpty else { throw DevOtpClientError.invalidResponse }
    }

    // Match Android's upper bound for safely displaying UTC year 9999.
    private static func validEpoch(_ value: Int64) -> Bool { (1...253_402_300_799).contains(value) }

    private static func opaque(_ value: String) -> Bool {
        value.utf8.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    private func call(
        _ method: String, _ path: String, json: [String: String]? = nil,
        cap: Int = 0, token: DevOtpToken? = nil
    ) async throws -> DevOtpHttpResponse {
        // Paths are private constants passed exclusively by the four methods.
        guard let url = URL(string: "http://127.0.0.1:18080" + path) else {
            throw DevOtpClientError.invalidInput
        }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 10)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let json {
            let body = try JSONEncoder().encode(json)
            guard body.count <= cap else { throw DevOtpClientError.invalidInput }
            request.httpBody = body
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        if let token {
            request.setValue("Bearer " + token.value, forHTTPHeaderField: "Authorization")
        }
        do {
            let response = try await transport.send(request)
            guard response.body.count <= 4096 else { throw DevOtpClientError.invalidResponse }
            try Task.checkCancellation()
            return response
        } catch is CancellationError {
            throw CancellationError()
        } catch let error as DevOtpClientError {
            throw error
        } catch {
            // Never surface Foundation errors: they may include request details.
            throw DevOtpClientError.unavailable
        }
    }

    private func check(_ response: DevOtpHttpResponse, status: Int) throws {
        guard response.cacheControl?.lowercased() == "no-store", response.retryAfter == nil else {
            throw DevOtpClientError.invalidResponse
        }
        switch response.status {
        case status: return
        case 404: throw DevOtpClientError.denied
        case 503: throw DevOtpClientError.unavailable
        case 400, 413: throw DevOtpClientError.invalidInput
        default: throw DevOtpClientError.invalidResponse
        }
    }

    private func decode<T: Decodable>(
        _ response: DevOtpHttpResponse, status: Int, keys: Set<String>
    ) throws -> T {
        try check(response, status: status)
        guard response.contentType?.split(separator: ";").first?.lowercased() == "application/json",
              let object = try? JSONSerialization.jsonObject(with: response.body) as? [String: Any],
              Set(object.keys) == keys,
              let result = try? JSONDecoder().decode(T.self, from: response.body) else {
            throw DevOtpClientError.invalidResponse
        }
        return result
    }

    private struct AcceptedWire: Decodable {
        let login_request: String
        let expires_in_seconds: Int
        let resend_after_seconds: Int
    }
    private struct IssuedWire: Decodable { let level: String; let expires_at: Int64 }
    private struct VerifiedWire: Decodable { let session_token: String; let session: IssuedWire }
    private struct StatusWire: Decodable { let level: String; let expires_at: Int64; let server_time: Int64 }
}
#endif
