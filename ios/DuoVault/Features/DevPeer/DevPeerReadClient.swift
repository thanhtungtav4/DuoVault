#if DEBUG && (targetEnvironment(simulator) || (os(macOS) && DEV_PEER_HOST_TEST))
import CoreFoundation
import Foundation

// Closed, metadata-only read requests. No caller path, body, raw device identity,
// local key, photo or OTP goes on these requests. A future test-only HTTP harness
// must bind each request to an independently verified device/session; the normal
// app has no implementation of this protocol and cannot authorize itself.
enum DevPeerReadOperation: String, Sendable {
    case devices = "/v1/dev/devices/list"
    case spaces = "/v1/dev/spaces/list"
}
struct DevPeerReadReply: Sendable {
    let status: Int
    let contentType: String?
    let cacheControl: String?
    let body: Data
}
protocol DevPeerReadTransport: Sendable {
    func read(_ operation: DevPeerReadOperation) async throws -> DevPeerReadReply
}
enum DevPeerReadError: Error, Equatable { case unavailable }

struct DevPeerReadClient: Sendable {
    private let transport: any DevPeerReadTransport
    init(transport: any DevPeerReadTransport) { self.transport = transport }
    func refresh(boundDevice: UUID) async throws -> DevPeerSnapshot {
        do {
            let devices = try DevPeerReadCodec.devices(await transport.read(.devices))
            guard DevPeerSnapshot(boundDevice: boundDevice, devices: devices, spaces: []) != nil else {
                throw DevPeerReadError.unavailable
            }
            try Task.checkCancellation()
            let spaces = try DevPeerReadCodec.spaces(await transport.read(.spaces))
            try Task.checkCancellation()
            guard let snapshot = DevPeerSnapshot(boundDevice: boundDevice, devices: devices, spaces: spaces) else {
                throw DevPeerReadError.unavailable
            }
            return snapshot
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            // All malformed/denied/absent/transport failures share one outcome.
            throw DevPeerReadError.unavailable
        }
    }
}

// The current fixture wire has a single array of records, three ASCII fields
// each; escaped names/values are not part of this fixture contract. Reject
// duplicates before trusting Foundation's last-key-wins JSON representation.
enum DevPeerReadCodec {
    private static let cap = 32_768
    static func devices(_ reply: DevPeerReadReply) throws -> [DevPeerDevice] {
        try rows(reply, root: "devices", keys: ["device_id", "status", "primary"]).map { row in
            guard let id = uuid(row["device_id"]), let text = row["status"] as? String,
                  let status = DevPeerDevice.Status(rawValue: text), let primary = boolean(row["primary"]) else {
                throw DevPeerReadError.unavailable
            }
            return DevPeerDevice(id: id, status: status, primary: primary)
        }
    }
    static func spaces(_ reply: DevPeerReadReply) throws -> [DevPeerSpace] {
        try rows(reply, root: "spaces", keys: ["space_id", "role", "locked"]).map { row in
            guard let id = uuid(row["space_id"]), let text = row["role"] as? String,
                  let role = DevPeerSpace.Role(rawValue: text), let locked = boolean(row["locked"]) else {
                throw DevPeerReadError.unavailable
            }
            return DevPeerSpace(id: id, role: role, locked: locked)
        }
    }
    private static func rows(_ reply: DevPeerReadReply, root: String, keys: Set<String>) throws -> [[String: Any]] {
        guard reply.status == 200, reply.body.count <= cap,
              reply.cacheControl?.lowercased() == "no-store",
              reply.contentType?.split(separator: ";").first?.lowercased() == "application/json",
              let text = String(data: reply.body, encoding: .utf8), !text.contains("\\"),
              text.utf8.allSatisfy({ $0 < 128 }),
              let obj = try JSONSerialization.jsonObject(with: reply.body) as? [String: Any],
              Set(obj.keys) == [root], let entries = obj[root] as? [[String: Any]], entries.count <= 256,
              entries.allSatisfy({ Set($0.keys) == keys }) else { throw DevPeerReadError.unavailable }
        let regex = try NSRegularExpression(pattern: #""([a-z_]+)"\s*:"#)
        let ns = text as NSString
        let names = regex.matches(in: text, range: NSRange(location: 0, length: ns.length))
            .map { ns.substring(with: $0.range(at: 1)) }
        guard names.count == 1 + entries.count * keys.count,
              names.filter({ $0 == root }).count == 1,
              keys.allSatisfy({ key in names.filter({ $0 == key }).count == entries.count }) else {
            throw DevPeerReadError.unavailable
        }
        return entries
    }
    private static func uuid(_ value: Any?) -> UUID? {
        guard let text = value as? String, text.utf8.count == 36,
              let id = UUID(uuidString: text), id.uuidString.lowercased() == text.lowercased(),
              id.uuidString != "00000000-0000-0000-0000-000000000000" else { return nil }
        return id
    }
    private static func boolean(_ value: Any?) -> Bool? {
        guard let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else { return nil }
        return number.boolValue
    }
}
#endif
