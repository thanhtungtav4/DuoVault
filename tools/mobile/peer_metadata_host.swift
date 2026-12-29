#if DEBUG && os(macOS) && DEV_PEER_HOST_TEST
import Foundation

private final class NoRedirect: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

// Explicit test executable, never built into the app. A local Rust test server
// provisions both fake peer capabilities. No caller path/body/credential can
// select a different network destination; no production proof is implemented.
private struct MetadataFixtureTransport: DevPeerReadTransport {
    let port: Int
    private let proof: String
    init(port: Int, proof: String) throws {
        guard (1025...65535).contains(port), proof.utf8.count == 64,
              proof.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { throw DevPeerReadError.unavailable }
        self.port = port
        self.proof = proof
    }
    func read(_ operation: DevPeerReadOperation) async throws -> DevPeerReadReply {
        var address = URLComponents()
        address.scheme = "http"; address.host = "127.0.0.1"; address.port = port; address.path = operation.rawValue
        guard let url = address.url else { throw DevPeerReadError.unavailable }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue(proof, forHTTPHeaderField: "X-Test-Peer-Proof")
        // Request body deliberately absent; the PG fixture rejects any bytes.
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false; config.httpCookieStorage = nil
        config.urlCredentialStorage = nil; config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.timeoutIntervalForRequest = 5; config.timeoutIntervalForResource = 10
        let session = URLSession(configuration: config, delegate: NoRedirect(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let (bytes, reply) = try await session.bytes(for: request)
        guard let response = reply as? HTTPURLResponse else { throw DevPeerReadError.unavailable }
        var body = Data()
        for try await byte in bytes {
            guard body.count < 32_768 else { throw DevPeerReadError.unavailable }
            body.append(byte)
        }
        return DevPeerReadReply(status: response.statusCode,
                                contentType: response.value(forHTTPHeaderField: "Content-Type"),
                                cacheControl: response.value(forHTTPHeaderField: "Cache-Control"), body: body)
    }
}

@main
private enum MetadataFixtureMain {
    static func main() async {
        do {
            let env = ProcessInfo.processInfo.environment
            guard let port = env["DUETVAULT_PEER_HOST_PORT"].flatMap(Int.init),
                  let ownerProof = env["DUETVAULT_PEER_OWNER_PROOF"], let memberProof = env["DUETVAULT_PEER_MEMBER_PROOF"],
                  let owner = env["DUETVAULT_PEER_OWNER_DEVICE"].flatMap(UUID.init(uuidString:)),
                  let member = env["DUETVAULT_PEER_MEMBER_DEVICE"].flatMap(UUID.init(uuidString:)),
                  let space = env["DUETVAULT_PEER_SPACE"].flatMap(UUID.init(uuidString:)),
                  let expected = env["DUETVAULT_PEER_EXPECT_JOINED"], ["0", "1"].contains(expected), owner != member, ownerProof != memberProof else { throw DevPeerReadError.unavailable }
            let first = DevPeerReadClient(transport: try MetadataFixtureTransport(port: port, proof: ownerProof))
            let second = DevPeerReadClient(transport: try MetadataFixtureTransport(port: port, proof: memberProof))
            async let ownerSnapshot = first.refresh(boundDevice: owner)
            async let memberSnapshot = second.refresh(boundDevice: member)
            let (o, m) = try await (ownerSnapshot, memberSnapshot)
            guard o.trust == .primary, m.trust == .primary,
                  o.spaces.count == 1, o.spaces.first == DevPeerSpace(id: space, role: .owner, locked: false),
                  m.spaces == (expected == "1" ? [DevPeerSpace(id: space, role: .member, locked: false)] : []) else { throw DevPeerReadError.unavailable }
            // Valid proof for the other actor cannot be presented as this
            // local bound ID; forged proof must not obtain a device list.
            do { _ = try await first.refresh(boundDevice: member); throw FixtureCheck.unexpectedSuccess }
            catch DevPeerReadError.unavailable { }
            let bad = DevPeerReadClient(transport: try MetadataFixtureTransport(port: port, proof: String(repeating: "0", count: 64)))
            do { _ = try await bad.refresh(boundDevice: owner); throw FixtureCheck.unexpectedSuccess }
            catch DevPeerReadError.unavailable { }
            print("Swift host actual TCP: two metadata snapshots and two denial controls passed")
        } catch {
            // No capability, device UUID, raw JSON or exception detail in logs.
            print("Swift host metadata fixture failed")
            exit(1)
        }
    }
    private enum FixtureCheck: Error { case unexpectedSuccess }
}
#endif
