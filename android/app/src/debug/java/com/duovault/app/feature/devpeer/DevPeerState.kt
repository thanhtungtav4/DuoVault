package com.duovault.app.feature.devpeer

import java.util.UUID

/** UI facts, not device proof, server authority, or key material. */
internal data class DevPeerDevice(val id: UUID, val status: Status, val primary: Boolean) {
    enum class Status { ACTIVE, REVOKED }
}
internal data class DevPeerSpace(val id: UUID, val role: Role, val locked: Boolean) {
    enum class Role { OWNER, MEMBER }
}
internal class DevPeerSnapshot private constructor(
    val devices: List<DevPeerDevice>,
    val spaces: List<DevPeerSpace>,
    val trust: Trust,
) {
    enum class Trust { PRIMARY, SECONDARY }
    companion object {
        // Bound ID comes only from the independently verified device adapter.
        fun fromBoundDevice(boundDevice: UUID, devices: List<DevPeerDevice>, spaces: List<DevPeerSpace>): DevPeerSnapshot? {
            if (devices.size > 256 || spaces.size > 256 || devices.map { it.id }.toSet().size != devices.size ||
                spaces.map { it.id }.toSet().size != spaces.size || devices.count { it.primary } != 1 ||
                devices.firstOrNull { it.primary }?.status != DevPeerDevice.Status.ACTIVE) return null
            val current = devices.firstOrNull { it.id == boundDevice && it.status == DevPeerDevice.Status.ACTIVE } ?: return null
            // Defensive copies, never retain a transport-owned mutable list.
            return DevPeerSnapshot(devices.toList(), spaces.toList(), if (current.primary) Trust.PRIMARY else Trust.SECONDARY)
        }
    }
}

// Main-thread UI reducer. No state persists across close/background; stale
// callbacks cannot resurrect a cleared snapshot. There is deliberately no
// viewing/unlock action before lease, key provisioning and crypto are wired.
internal class DevPeerState {
    enum class Phase { CLOSED, OTP_ONLY, CHECKING, AVAILABLE, UNAVAILABLE }
    enum class Action { LIST, CREATE, MAKE_INVITE, ACCEPT_INVITE, LEAVE, REVOKE }
    internal class Ticket internal constructor(internal val generation: UUID)

    var phase = Phase.CLOSED
        private set
    var snapshot: DevPeerSnapshot? = null
        private set
    private var generation = UUID.randomUUID()

    fun otpSignedIn() = invalidate(Phase.OTP_ONLY)

    fun beginBoundRefresh(): Ticket? {
        if (phase == Phase.CLOSED || phase == Phase.CHECKING) return null
        invalidate(Phase.CHECKING)
        return Ticket(generation)
    }

    fun apply(value: DevPeerSnapshot?, ticket: Ticket) {
        if (phase != Phase.CHECKING || ticket.generation != generation) return
        generation = UUID.randomUUID()
        snapshot = value
        phase = if (value == null) Phase.UNAVAILABLE else Phase.AVAILABLE
    }

    fun close() = invalidate(Phase.CLOSED)
    fun unavailable() = invalidate(Phase.UNAVAILABLE)

    private fun invalidate(next: Phase) {
        generation = UUID.randomUUID()
        snapshot = null
        phase = next
    }

    // Visibility only, never an authorization decision. Server proof / reauth
    // will be checked afresh before any mutation.
    fun visibleActions(spaceId: UUID? = null): Set<Action> {
        val current = snapshot ?: return emptySet()
        if (phase != Phase.AVAILABLE) return emptySet()
        if (current.trust != DevPeerSnapshot.Trust.PRIMARY) return setOf(Action.LIST)
        if (spaceId == null) return setOf(Action.LIST, Action.CREATE, Action.ACCEPT_INVITE)
        val space = current.spaces.firstOrNull { it.id == spaceId && !it.locked } ?: return setOf(Action.LIST)
        return when (space.role) {
            DevPeerSpace.Role.OWNER -> setOf(Action.LIST, Action.MAKE_INVITE, Action.REVOKE)
            DevPeerSpace.Role.MEMBER -> setOf(Action.LIST, Action.LEAVE)
        }
    }
}
