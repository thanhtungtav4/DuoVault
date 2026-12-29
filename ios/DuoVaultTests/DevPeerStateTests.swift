#if DEBUG && (targetEnvironment(simulator) || (os(macOS) && DEV_PEER_HOST_TEST))
import Foundation
import XCTest
@testable import DuoVault

final class DevPeerStateTests: XCTestCase {
    private let primary = UUID()
    private let secondary = UUID()
    private let owned = UUID()
    private let joined = UUID()
    private let locked = UUID()
    private var devices: [DevPeerDevice] {
        [.init(id: primary, status: .active, primary: true), .init(id: secondary, status: .active, primary: false)]
    }
    private var spaces: [DevPeerSpace] {
        [.init(id: owned, role: .owner, locked: false), .init(id: joined, role: .member, locked: false), .init(id: locked, role: .owner, locked: true)]
    }
    private func snapshot(_ id: UUID) throws -> DevPeerSnapshot {
        try XCTUnwrap(DevPeerSnapshot(boundDevice: id, devices: devices, spaces: spaces))
    }
    func testOtpAloneNeverShowsActions() throws {
        var state = DevPeerState()
        XCTAssertNil(state.beginBoundRefresh())
        state.otpSignedIn()
        XCTAssertEqual(state.phase, .otpOnly)
        XCTAssertEqual(state.visibleActions(), [])
        XCTAssertNil(state.snapshot)
    }
    func testVerifiedPrimaryAndSecondaryDoNotShareSensitiveActions() throws {
        var state = DevPeerState()
        state.otpSignedIn()
        state.apply(try snapshot(primary), ticket: try XCTUnwrap(state.beginBoundRefresh()))
        XCTAssertEqual(state.visibleActions(), [.list, .create, .acceptInvite])
        XCTAssertEqual(state.visibleActions(spaceID: owned), [.list, .makeInvite, .revoke])
        XCTAssertEqual(state.visibleActions(spaceID: joined), [.list, .leave])
        XCTAssertEqual(state.visibleActions(spaceID: locked), [.list])
        XCTAssertEqual(state.visibleActions(spaceID: UUID()), [.list])
        state.otpSignedIn()
        state.apply(try snapshot(secondary), ticket: try XCTUnwrap(state.beginBoundRefresh()))
        XCTAssertEqual(state.visibleActions(), [.list])
        XCTAssertEqual(state.visibleActions(spaceID: owned), [.list])
    }
    func testNoTrustOnUnboundRevokedOrConflictingSnapshot() {
        XCTAssertNil(DevPeerSnapshot(boundDevice: UUID(), devices: devices, spaces: spaces))
        XCTAssertNil(DevPeerSnapshot(boundDevice: secondary, devices: [devices[0], .init(id: secondary, status: .revoked, primary: false)], spaces: spaces))
        XCTAssertNil(DevPeerSnapshot(boundDevice: primary, devices: devices + [devices[0]], spaces: spaces))
        XCTAssertNil(DevPeerSnapshot(boundDevice: primary, devices: devices, spaces: spaces + [spaces[0]]))
        XCTAssertNil(DevPeerSnapshot(boundDevice: primary, devices: [.init(id: primary, status: .revoked, primary: true), devices[1]], spaces: spaces))
        XCTAssertNil(DevPeerSnapshot(boundDevice: secondary, devices: [.init(id: primary, status: .active, primary: false), devices[1]], spaces: spaces))
    }
    func testCloseAndReopenRejectLateCompletion() throws {
        var state = DevPeerState()
        state.otpSignedIn()
        let old = try XCTUnwrap(state.beginBoundRefresh())
        XCTAssertNil(state.beginBoundRefresh())
        state.close()
        state.apply(try snapshot(primary), ticket: old)
        XCTAssertEqual(state.phase, .closed)
        XCTAssertNil(state.snapshot)
        state.otpSignedIn()
        let new = try XCTUnwrap(state.beginBoundRefresh())
        state.apply(try snapshot(primary), ticket: old)
        XCTAssertEqual(state.phase, .checking)
        XCTAssertNil(state.snapshot)
        state.apply(try snapshot(secondary), ticket: new)
        state.apply(try snapshot(primary), ticket: new)
        XCTAssertEqual(state.visibleActions(), [.list])
    }
    func testDeniedOrUnavailableErasesOldSnapshot() throws {
        var state = DevPeerState()
        state.otpSignedIn()
        state.apply(try snapshot(primary), ticket: try XCTUnwrap(state.beginBoundRefresh()))
        let inFlight = try XCTUnwrap(state.beginBoundRefresh())
        XCTAssertNil(state.snapshot)
        state.unavailable()
        state.apply(try snapshot(primary), ticket: inFlight)
        XCTAssertEqual(state.visibleActions(), [])
        XCTAssertNil(state.snapshot)
        state.apply(nil, ticket: try XCTUnwrap(state.beginBoundRefresh()))
        XCTAssertEqual(state.phase, .unavailable)
    }
}
#endif
