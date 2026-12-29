#if DEBUG && (targetEnvironment(simulator) || (os(macOS) && DEV_PEER_HOST_TEST))
import Foundation
import XCTest
@testable import DuoVault

private actor ReadFixture: DevPeerReadTransport {
    var replies: [DevPeerReadReply]
    var calls: [DevPeerReadOperation] = []
    init(_ replies: [DevPeerReadReply]) { self.replies = replies }
    func read(_ operation: DevPeerReadOperation) async throws -> DevPeerReadReply {
        calls.append(operation)
        guard !replies.isEmpty else { throw DevPeerReadError.unavailable }
        return replies.removeFirst()
    }
}

@MainActor
final class DevPeerReadClientTests: XCTestCase {
    private let id = UUID(uuidString: "11111111-2222-4333-8444-555555555555")!
    private let space = UUID(uuidString: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")!
    private var device: String { #"{"device_id":"\#(id.uuidString)","status":"active","primary":true}"# }
    private var row: String { #"{"space_id":"\#(space.uuidString)","role":"owner","locked":false}"# }
    private func reply(_ text: String, status: Int = 200, cache: String? = "no-store") -> DevPeerReadReply {
        DevPeerReadReply(status: status, contentType: "application/json", cacheControl: cache, body: Data(text.utf8))
    }
    func testReadFixedRoutesAndBindSnapshot() async throws {
        let t = ReadFixture([reply(#"{"devices":[\#(device)]}"#), reply(#"{"spaces":[\#(row)]}"#)])
        let s = try await DevPeerReadClient(transport: t).refresh(boundDevice: id)
        XCTAssertEqual(s.trust, .primary)
        XCTAssertEqual(s.spaces.map(\.id), [space])
        let calls = await t.calls
        XCTAssertEqual(calls.map(\.rawValue), ["/v1/dev/devices/list", "/v1/dev/spaces/list"])
    }
    func testAllDenialsAreGenericAndNoSecondReadAfterFailure() async throws {
        for bad in [reply("{}", status: 404), reply("{}", status: 503), reply(#"{"devices":[\#(device)]}"#, cache: nil)] {
            let t = ReadFixture([bad])
            do { _ = try await DevPeerReadClient(transport: t).refresh(boundDevice: id); XCTFail("accepted") }
            catch { XCTAssertEqual(error as? DevPeerReadError, .unavailable) }
            let calls = await t.calls
            XCTAssertEqual(calls, [.devices])
        }
    }
    func testUnknownBoundDevicePreventsSpaceRead() async {
        let t = ReadFixture([reply(#"{"devices":[\#(device)]}"#)])
        do { _ = try await DevPeerReadClient(transport: t).refresh(boundDevice: UUID()); XCTFail("accepted") }
        catch { XCTAssertEqual(error as? DevPeerReadError, .unavailable) }
        let calls = await t.calls
        XCTAssertEqual(calls, [.devices])
    }
    func testStrictFixtureShapeAndDuplicateKeys() throws {
        let badRows = [row.replacingOccurrences(of: "false", with: "0"), row.replacingOccurrences(of: "false", with: "\"false\""), row.replacingOccurrences(of: "owner", with: "other"), row.dropLast() + ",\"locked\":true}", row.dropLast() + ",\"extra\":true}", row.replacingOccurrences(of: "locked", with: "lock\\u0065d")]
        for bad in badRows { XCTAssertThrowsError(try DevPeerReadCodec.spaces(reply(#"{"spaces":[\#(bad)]}"#))) }
        XCTAssertThrowsError(try DevPeerReadCodec.spaces(reply(#"{"spaces":[],"spaces":[\#(row)]}"#)))
        XCTAssertThrowsError(try DevPeerReadCodec.spaces(reply(#"{"spaces":[\#(row)]} {}"#)))
        XCTAssertThrowsError(try DevPeerReadCodec.devices(reply(#"{"devices":[\#(device.replacingOccurrences(of: "true", with: "1"))]}"#)))
        XCTAssertThrowsError(try DevPeerReadCodec.spaces(reply(String(repeating: " ", count: 32_769))))
    }
}
#endif
