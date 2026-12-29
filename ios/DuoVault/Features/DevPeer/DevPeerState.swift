#if DEBUG && (targetEnvironment(simulator) || (os(macOS) && DEV_PEER_HOST_TEST))
import Foundation

// No OTP result or caller-selected device is authority. The adapter will supply
// the current device ID only after separate proof and a successful server bind.
struct DevPeerDevice: Equatable, Sendable {
    enum Status: String, Sendable { case active, revoked }
    let id: UUID
    let status: Status
    let primary: Bool
}

struct DevPeerSpace: Equatable, Sendable {
    enum Role: String, Sendable { case owner, member }
    let id: UUID
    let role: Role
    let locked: Bool
}

struct DevPeerSnapshot: Equatable, Sendable {
    enum Trust: Sendable { case primary, secondary }
    let devices: [DevPeerDevice]
    let spaces: [DevPeerSpace]
    let trust: Trust

    // In particular, do not infer trust from a primary row belonging to a
    // different device. Conflicting, duplicate or unbound snapshots fail shut.
    init?(boundDevice: UUID, devices: [DevPeerDevice], spaces: [DevPeerSpace]) {
        guard devices.count <= 256, spaces.count <= 256,
              Set(devices.map(\.id)).count == devices.count,
              Set(spaces.map(\.id)).count == spaces.count,
              devices.filter(\.primary).count == 1,
              devices.first(where: { $0.primary })?.status == .active,
              let current = devices.first(where: { $0.id == boundDevice }),
              current.status == .active else { return nil }
        self.devices = devices
        self.spaces = spaces
        trust = current.primary ? .primary : .secondary
    }
}

// Membership/list UI independent of the pending lease/key stack. This does not
// grant server permission or unlock a vault. No media or key material is held.
struct DevPeerState: Sendable {
    enum Phase: Equatable, Sendable { case closed, otpOnly, checking, available, unavailable }
    enum Action: Hashable, Sendable { case list, create, makeInvite, acceptInvite, leave, revoke }
    struct Ticket: Equatable, Sendable { fileprivate let generation: UUID }

    private(set) var phase: Phase = .closed
    private(set) var snapshot: DevPeerSnapshot?
    private var generation = UUID()

    mutating func otpSignedIn() {
        invalidate(.otpOnly)
    }

    // Call only from the independently verified session/device adapter, never
    // on receipt of OTP alone. This is a UI ticket, not a server credential.
    mutating func beginBoundRefresh() -> Ticket? {
        guard phase != .closed, phase != .checking else { return nil }
        invalidate(.checking)
        return Ticket(generation: generation)
    }

    mutating func apply(_ value: DevPeerSnapshot?, ticket: Ticket) {
        guard phase == .checking, ticket.generation == generation else { return }
        generation = UUID() // consume a completion exactly once
        snapshot = value
        phase = value == nil ? .unavailable : .available
    }

    // Backgrounding, loss of a session, network denial, or revocation forgets
    // all content metadata and invalidates every pending response. Unlocking
    // must re-enter the flow with fresh server facts.
    mutating func close() { invalidate(.closed) }
    mutating func unavailable() { invalidate(.unavailable) }

    private mutating func invalidate(_ next: Phase) {
        generation = UUID()
        snapshot = nil
        phase = next
    }

    // This is the maximum set this preliminary UI can present, not permission.
    // Real write actions will additionally require server verification/reauth.
    func visibleActions(spaceID: UUID? = nil) -> Set<Action> {
        guard phase == .available, let snapshot else { return [] }
        guard snapshot.trust == .primary else { return [.list] }
        guard let spaceID else { return [.list, .create, .acceptInvite] }
        guard let space = snapshot.spaces.first(where: { $0.id == spaceID }), !space.locked else { return [.list] }
        switch space.role {
        case .owner: return [.list, .makeInvite, .revoke]
        case .member: return [.list, .leave]
        }
    }
}
#endif
