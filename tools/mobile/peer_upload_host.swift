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
        case reserve, issue, part(UUID), complete(UUID), manifest, commit, depart, revoke
        var path: String {
            switch self {
            case .reserve: "/v1/dev/upload/reserve"
            case .issue: "/v1/dev/upload/issue"
            case .part(let id): "/v1/dev/upload/parts/\(id.uuidString.lowercased())"
            case .complete(let id): "/v1/dev/upload/complete/\(id.uuidString.lowercased())"
            case .manifest: "/v1/dev/upload/manifest"
            case .commit: "/v1/dev/upload/commit"
            case .depart: "/v1/dev/upload/peer-depart"
            case .revoke: "/v1/dev/upload/peer-revoke"
            }
        }
        var broker: Bool { switch self { case .part, .complete: true; default: false } }
        var method: String { if case .part = self { "PUT" } else { "POST" } }
    }
    @discardableResult
    func request(_ op: Operation, _ body: Data, expected: Int = 204) async throws -> Data {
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
        var result = Data()
        for try await byte in bytes { guard result.count < 128 else { throw FixtureError.unavailable }; result.append(byte) }
        if expected == 204 && !result.isEmpty { throw FixtureError.unavailable }
        return result
    }
}
private struct Reserve: Encodable {
    struct Object: Encodable { let id: UUID; let kind = "original"; let size: Int; let digest: [UInt8] }
    let space: UUID; let upload: UUID; let item: UUID; let operation: UUID; let objects: [Object]
}
private struct Issue: Encodable { let ticket: UUID; let object: UUID; let part = 0; let offset = 0; let size: Int; let digest: [UInt8] }
private struct ManifestInput: Encodable { let object: UUID }
private struct ManifestReply: Decodable { let manifest_version: UInt64 }
private struct Commit: Encodable { let space_id: UUID; let upload_id: UUID; let operation_id: UUID; let expected_manifest_version: UInt64 }
private func idBytes(_ id: UUID) -> Data { var raw = id.uuid; return withUnsafeBytes(of: &raw) { Data($0) } }

// Work7 host-only lease/ticket/challenge and proxy read transport. No concrete
// transport is linked into either app. The fixture proof is not real PoP.
private struct ReadTransport {
    enum Operation {
        case lease, ticket, challenge, read(UUID)
        var path: String { switch self {
            case .lease: "/v1/dev/read/lease"
            case .ticket: "/v1/dev/read/ticket"
            case .challenge: "/v1/dev/read/challenge"
            case .read(let id): "/v1/dev/read/\(id.uuidString.lowercased())"
        } }
        var proxy: Bool { if case .read = self { true } else { false } }
    }
    let app: Int, proxy: Int
    private let memberProof: String, proxyProof: String
    init(app: Int, proxy: Int, memberProof: String, proxyProof: String) throws {
        guard (1025...65535).contains(app), (1025...65535).contains(proxy), app != proxy, memberProof != proxyProof,
              [memberProof,proxyProof].allSatisfy({ $0.utf8.count == 64 && $0.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) }) else { throw FixtureError.unavailable }
        self.app = app; self.proxy = proxy; self.memberProof = memberProof; self.proxyProof = proxyProof
    }
    func request<T: Encodable>(_ op: Operation, _ input: T, expected: Int = 200, limit: Int = 4096) async throws -> Data {
        guard (1...131_072).contains(limit) else { throw FixtureError.unavailable }
        var address = URLComponents()
        address.scheme = "http"; address.host = "127.0.0.1"; address.port = op.proxy ? proxy : app; address.path = op.path
        guard let url = address.url else { throw FixtureError.unavailable }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("Bearer \(op.proxy ? proxyProof : memberProof)", forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(input)
        guard let body = request.httpBody, body.count <= 4096 else { throw FixtureError.unavailable }
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false; config.httpCookieStorage = nil
        config.urlCredentialStorage = nil; config.urlCache = nil; config.connectionProxyDictionary = [:]
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.timeoutIntervalForRequest = 5; config.timeoutIntervalForResource = 10
        let session = URLSession(configuration: config, delegate: NoRedirect(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let (bytes, reply) = try await session.bytes(for: request)
        guard let response = reply as? HTTPURLResponse, response.statusCode == expected,
              response.value(forHTTPHeaderField: "Cache-Control") == "no-store" else { throw FixtureError.unavailable }
        var result = Data()
        for try await byte in bytes { guard result.count < limit else { throw FixtureError.unavailable }; result.append(byte) }
        if expected == 200 && op.proxy {
            guard response.value(forHTTPHeaderField: "Content-Type") == "application/octet-stream",
                  response.value(forHTTPHeaderField: "Content-Length") == String(result.count) else { throw FixtureError.unavailable }
        }
        if expected == 404 && op.proxy && !result.isEmpty { throw FixtureError.unavailable }
        return result
    }
}
private struct LeaseInput: Encodable { let space: UUID }
private struct LeaseReply: Decodable { let lease: UUID }
private struct TicketInput: Encodable { let space: UUID; let lease: UUID; let object: UUID; let start = 0; let len: Int; let prefetch = false }
private struct TicketReply: Decodable { let ticket: UUID; let start: Int; let len: Int }
private struct ChallengeInput: Encodable { let ticket: UUID }
private struct ChallengeReply: Decodable { let challenge: UUID; let proof: [UInt8] }
private struct ReadInput: Encodable { let challenge: UUID; let proof: [UInt8]; let start = 0; let len: Int }
private struct PeerContext {
    let recipient: DevPeerFixtureRecipient
    let owner: DevPeerFixtureOwner
    let reader: ReadTransport
    let denied: ReadTransport
    let grant: DevPeerFixtureGrant
    init(env: [String:String], space: UUID, object: UUID) throws {
        guard let ownerId = env["DUETVAULT_PEER_OWNER_DEVICE"].flatMap(UUID.init(uuidString:)),
              let memberId = env["DUETVAULT_PEER_MEMBER_DEVICE"].flatMap(UUID.init(uuidString:)), ownerId != memberId,
              let version = env["DUETVAULT_PEER_MEMBERSHIP_VERSION"].flatMap(UInt64.init), version > 0,
              let app = env["DUETVAULT_PEER_READ_APP_PORT"].flatMap(Int.init),
              let proxy = env["DUETVAULT_PEER_READ_PROXY_PORT"].flatMap(Int.init),
              let memberProof = env["DUETVAULT_PEER_READ_MEMBER_PROOF"],
              let proxyProof = env["DUETVAULT_PEER_READ_PROXY_PROOF"] else { throw FixtureError.unavailable }
        owner = try DevPeerFixtureOwner(device: idBytes(ownerId), space: idBytes(space), epoch: 1, object: idBytes(object), membershipVersion: version)
        recipient = try DevPeerFixtureRecipient(device: idBytes(memberId), ownerDevice: idBytes(ownerId), ownerPublic: owner.publicIdentity(), space: idBytes(space), epoch: 1, object: idBytes(object), membershipVersion: version)
        grant = try owner.grantForPeer(recipientPublic: recipient.publicIdentity(), expectedDevice: idBytes(memberId))
        reader = try ReadTransport(app: app, proxy: proxy, memberProof: memberProof, proxyProof: proxyProof)
        denied = try ReadTransport(app: app, proxy: proxy, memberProof: String(repeating: "0",count: 64), proxyProof: proxyProof)
    }
    func download(space: UUID, object: UUID, expected: Data, uploader: UploadTransport) async throws {
        _ = try await denied.request(.lease,LeaseInput(space:space),expected:404)
        let lease = try JSONDecoder().decode(LeaseReply.self,from: try await reader.request(.lease,LeaseInput(space:space)))
        let ticket = try JSONDecoder().decode(TicketReply.self,from: try await reader.request(.ticket,TicketInput(space:space,lease:lease.lease,object:object,len:expected.count)))
        guard ticket.start == 0, ticket.len == expected.count else { throw FixtureError.unavailable }
        let challenge = try JSONDecoder().decode(ChallengeReply.self,from: try await reader.request(.challenge,ChallengeInput(ticket:ticket.ticket)))
        guard challenge.proof.count == 32 else { throw FixtureError.unavailable }
        let bad = ReadInput(challenge:challenge.challenge,proof:Array(repeating:0,count:32),len:expected.count)
        _ = try await reader.request(.read(ticket.ticket),bad,expected:404)
        let fresh = try JSONDecoder().decode(ChallengeReply.self,from: try await reader.request(.challenge,ChallengeInput(ticket:ticket.ticket)))
        guard fresh.proof.count == 32, fresh.challenge != challenge.challenge else { throw FixtureError.unavailable }
        let input = ReadInput(challenge:fresh.challenge,proof:fresh.proof,len:expected.count)
        let bytes = try await reader.request(.read(ticket.ticket),input,limit:expected.count)
        // Independent recipient has never received the raw file/container key.
        guard bytes == expected, recipient.authenticateDownload(grant:grant,ciphertext:bytes) else { throw FixtureError.unavailable }
        var badBytes = bytes; badBytes[badBytes.index(before:badBytes.endIndex)] ^= 1
        guard !recipient.authenticateDownload(grant:grant,ciphertext:badBytes) else { throw FixtureError.unavailable }
        _ = try await reader.request(.read(ticket.ticket),input,expected:404)
        // Member departure keeps H1 grace for an issued read, but cannot
        // mint via the old lease. Hard device revocation cuts both paths.
        let staleLease = try JSONDecoder().decode(LeaseReply.self,from: try await reader.request(.lease,LeaseInput(space:space)))
        let staleIssue = TicketInput(space:space,lease:staleLease.lease,object:object,len:expected.count)
        let staleTicket = try JSONDecoder().decode(TicketReply.self,from: try await reader.request(.ticket,staleIssue))
        let leaseOnly = try JSONDecoder().decode(LeaseReply.self,from: try await reader.request(.lease,LeaseInput(space:space)))
        guard leaseOnly.lease != staleLease.lease else { throw FixtureError.unavailable }
        let deniedIssue = TicketInput(space:space,lease:leaseOnly.lease,object:object,len:expected.count)
        let staleChallengeRequest = ChallengeInput(ticket:staleTicket.ticket)
        let staleChallenge = try JSONDecoder().decode(ChallengeReply.self,from: try await reader.request(.challenge,staleChallengeRequest))
        guard staleChallenge.proof.count == 32 else { throw FixtureError.unavailable }
        let staleRead = ReadInput(challenge:staleChallenge.challenge,proof:staleChallenge.proof,len:expected.count)
        guard let mode = ProcessInfo.processInfo.environment["DUETVAULT_PEER_DEVICE_REVOKE"], ["0","1"].contains(mode) else { throw FixtureError.unavailable }
        let hard = mode == "1"
        try await uploader.request(hard ? .revoke : .depart,Data())
        _ = try await reader.request(.lease,LeaseInput(space:space),expected:404)
        _ = try await reader.request(.ticket,deniedIssue,expected:404)
        if hard {
            _ = try await reader.request(.challenge,staleChallengeRequest,expected:404)
            _ = try await reader.request(.read(staleTicket.ticket),staleRead,expected:404)
        } else {
            let late = try await reader.request(.read(staleTicket.ticket),staleRead,limit:expected.count)
            guard late == expected, recipient.authenticateDownload(grant:grant,ciphertext:late) else { throw FixtureError.unavailable }
        }
        print("Swift host independent recipient grant + exact ciphertext read + revoked lease denial passed")
    }
}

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
            let peer = try env["DUETVAULT_PEER_READ_APP_PORT"] == nil ? nil : PeerContext(env:env,space:space,object:object)
            let image = try peer?.owner.image() ?? DevPeerFixtureImage(space: idBytes(space), epoch: 1, object: idBytes(object))
            let ciphertext = image.ciphertext(), digest = Array(image.ciphertextDigest())
            guard digest.count == 32, !ciphertext.isEmpty, ciphertext.count <= 131_072,
                  image.authenticSyntheticImage(ciphertext: ciphertext) else { throw FixtureError.unavailable }
            let client = try UploadTransport(app: app, broker: broker, proof: proof)
            let denied = try UploadTransport(app: app, broker: broker, proof: String(repeating: "0", count: 64))
            let reserve = try JSONEncoder().encode(Reserve(space: space, upload: upload, item: UUID(), operation: UUID(), objects: [.init(id: object, size: ciphertext.count, digest: digest)]))
            let ticket = UUID()
            let issue = try JSONEncoder().encode(Issue(ticket: ticket, object: object, size: ciphertext.count, digest: digest))
            try await denied.request(.reserve, reserve, expected: 404)
            try await client.request(.reserve, reserve)
            let manifest = try JSONEncoder().encode(ManifestInput(object: object))
            try await denied.request(.manifest, manifest, expected: 404)
            let version = try JSONDecoder().decode(ManifestReply.self, from: try await client.request(.manifest, manifest, expected: 200)).manifest_version
            guard version > 0 else { throw FixtureError.unavailable }
            let commit = try JSONEncoder().encode(Commit(space_id: space, upload_id: upload, operation_id: UUID(), expected_manifest_version: version))
            try await client.request(.commit, commit, expected: 404)
            try await client.request(.issue, issue)
            try await client.request(.part(ticket), ciphertext)
            try await client.request(.part(ticket), ciphertext, expected: 404)
            try await client.request(.complete(object), Data())
            let refreshed = try JSONDecoder().decode(ManifestReply.self, from: try await client.request(.manifest, manifest, expected: 200)).manifest_version
            guard refreshed == version else { throw FixtureError.unavailable }
            try await client.request(.commit, commit)
            try await client.request(.commit, commit)
            print("Swift host real core synthetic image upload: committed and retry controls passed")
            if let peer { try await peer.download(space:space,object:object,expected:ciphertext,uploader:client) }
        } catch {
            print("Swift host upload fixture failed")
            exit(1)
        }
    }
}
#endif
