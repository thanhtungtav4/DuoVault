#if DEBUG && os(macOS) && DEV_PEER_HOST_TEST
import Foundation

private enum FixtureError: Error { case unavailable, unexpectedSuccess }
private final class NoRedirect: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

// Host-only, fixed loopback transport. No ordinary app target includes this source.
private struct UploadTransport {
    let app: Int
    let broker: Int
    private let proof: String
    init(app: Int, broker: Int, proof: String) throws {
        guard (1025...65535).contains(app), (1025...65535).contains(broker), app != broker,
              proof.utf8.count == 64, proof.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { throw FixtureError.unavailable }
        self.app = app; self.broker = broker; self.proof = proof
    }
    enum Operation {
        case reserve, issue, part(UUID), complete(UUID), commit
        var path: String {
            switch self {
            case .reserve: "/v1/dev/upload/reserve"
            case .issue: "/v1/dev/upload/issue"
            case .part(let id): "/v1/dev/upload/parts/\(id.uuidString.lowercased())"
            case .complete(let id): "/v1/dev/upload/complete/\(id.uuidString.lowercased())"
            case .commit: "/v1/dev/upload/commit"
            }
        }
        var broker: Bool { switch self { case .part, .complete: true; default: false } }
        var method: String { if case .part = self { "PUT" } else { "POST" } }
    }
    func request(_ op: Operation, _ body: Data, expected: Int = 204) async throws {
        guard body.count <= 131_072 else { throw FixtureError.unavailable }
        var address = URLComponents()
        address.scheme = "http"; address.host = "127.0.0.1"; address.port = op.broker ? broker : app; address.path = op.path
        guard let url = address.url else { throw FixtureError.unavailable }
        var request = URLRequest(url: url)
        request.httpMethod = op.method
        request.setValue("Bearer \(proof)", forHTTPHeaderField: "Authorization")
        request.setValue(op.method == "PUT" ? "application/octet-stream" : "application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = body
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false; config.httpCookieStorage = nil
        config.urlCredentialStorage = nil; config.urlCache = nil
        config.connectionProxyDictionary = [:]
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.timeoutIntervalForRequest = 5; config.timeoutIntervalForResource = 10
        let session = URLSession(configuration: config, delegate: NoRedirect(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let (bytes, reply) = try await session.bytes(for: request)
        guard let response = reply as? HTTPURLResponse, response.statusCode == expected,
              response.value(forHTTPHeaderField: "Cache-Control") == "no-store" else { throw FixtureError.unavailable }
        var length = 0
        for try await _ in bytes { length += 1; guard length <= 128 else { throw FixtureError.unavailable } }
        if expected == 204 && length != 0 { throw FixtureError.unavailable }
    }
}
private struct Reserve: Encodable {
    struct Object: Encodable { let id: UUID; let kind = "original"; let size: Int; let digest: [UInt8] }
    let space: UUID; let upload: UUID; let item: UUID; let operation: UUID; let objects: [Object]
}
private struct Issue: Encodable { let ticket: UUID; let object: UUID; let part = 0; let offset = 0; let size: Int; let digest: [UInt8] }
private struct Commit: Encodable { let space_id: UUID; let upload_id: UUID; let operation_id: UUID }
private func idBytes(_ id: UUID) -> Data { var raw = id.uuid; return withUnsafeBytes(of: &raw) { Data($0) } }

@main
private enum UploadFixtureMain {
    static func main() async {
        do {
            let env = ProcessInfo.processInfo.environment
            guard let app = env["DUETVAULT_PEER_UPLOAD_APP_PORT"].flatMap(Int.init),
                  let broker = env["DUETVAULT_PEER_UPLOAD_BROKER_PORT"].flatMap(Int.init),
                  let proof = env["DUETVAULT_PEER_UPLOAD_PROOF"],
                  let space = env["DUETVAULT_PEER_SPACE"].flatMap(UUID.init(uuidString:)),
                  let upload = env["DUETVAULT_PEER_UPLOAD_ID"].flatMap(UUID.init(uuidString:)),
                  let object = env["DUETVAULT_PEER_OBJECT_ID"].flatMap(UUID.init(uuidString:)) else { throw FixtureError.unavailable }
            let image = try DevPeerFixtureImage(space: idBytes(space), epoch: 1, object: idBytes(object))
            let ciphertext = image.ciphertext(), digest = Array(image.ciphertextDigest())
            guard digest.count == 32, !ciphertext.isEmpty, ciphertext.count <= 131_072,
                  image.authenticSyntheticImage(ciphertext: ciphertext) else { throw FixtureError.unavailable }
            let client = try UploadTransport(app: app, broker: broker, proof: proof)
            let denied = try UploadTransport(app: app, broker: broker, proof: String(repeating: "0", count: 64))
            let reserve = try JSONEncoder().encode(Reserve(space: space, upload: upload, item: UUID(), operation: UUID(), objects: [.init(id: object, size: ciphertext.count, digest: digest)]))
            let ticket = UUID()
            let issue = try JSONEncoder().encode(Issue(ticket: ticket, object: object, size: ciphertext.count, digest: digest))
            let commit = try JSONEncoder().encode(Commit(space_id: space, upload_id: upload, operation_id: UUID()))
            try await denied.request(.reserve, reserve, expected: 404)
            try await client.request(.reserve, reserve)
            try await client.request(.commit, commit, expected: 404)
            try await client.request(.issue, issue)
            try await client.request(.part(ticket), ciphertext)
            try await client.request(.part(ticket), ciphertext, expected: 404)
            try await client.request(.complete(object), Data())
            try await client.request(.commit, commit)
            try await client.request(.commit, commit)
            print("Swift host real core synthetic image upload: committed and retry controls passed")
        } catch {
            print("Swift host upload fixture failed")
            exit(1)
        }
    }
}
#endif
