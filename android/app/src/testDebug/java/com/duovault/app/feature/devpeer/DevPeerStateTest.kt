package com.duovault.app.feature.devpeer

import java.util.UUID
import org.junit.Assert.*
import org.junit.Test

class DevPeerStateTest {
    private val primary = UUID.randomUUID()
    private val secondary = UUID.randomUUID()
    private val owned = UUID.randomUUID()
    private val joined = UUID.randomUUID()
    private val locked = UUID.randomUUID()
    private val devices = listOf(DevPeerDevice(primary, DevPeerDevice.Status.ACTIVE, true), DevPeerDevice(secondary, DevPeerDevice.Status.ACTIVE, false))
    private val spaces = listOf(DevPeerSpace(owned, DevPeerSpace.Role.OWNER, false), DevPeerSpace(joined, DevPeerSpace.Role.MEMBER, false), DevPeerSpace(locked, DevPeerSpace.Role.OWNER, true))
    private fun snapshot(id: UUID) = checkNotNull(DevPeerSnapshot.fromBoundDevice(id, devices, spaces))

    @Test fun otpAloneNeverShowsActions() {
        val state = DevPeerState()
        assertNull(state.beginBoundRefresh())
        state.otpSignedIn()
        assertEquals(DevPeerState.Phase.OTP_ONLY, state.phase)
        assertTrue(state.visibleActions().isEmpty())
        assertNull(state.snapshot)
    }
    @Test fun primaryAndSecondaryActionsDiffer() {
        val state = DevPeerState()
        state.otpSignedIn()
        state.apply(snapshot(primary), checkNotNull(state.beginBoundRefresh()))
        assertEquals(setOf(DevPeerState.Action.LIST, DevPeerState.Action.CREATE, DevPeerState.Action.ACCEPT_INVITE), state.visibleActions())
        assertEquals(setOf(DevPeerState.Action.LIST, DevPeerState.Action.MAKE_INVITE, DevPeerState.Action.REVOKE), state.visibleActions(owned))
        assertEquals(setOf(DevPeerState.Action.LIST, DevPeerState.Action.LEAVE), state.visibleActions(joined))
        assertEquals(setOf(DevPeerState.Action.LIST), state.visibleActions(locked))
        assertEquals(setOf(DevPeerState.Action.LIST), state.visibleActions(UUID.randomUUID()))
        state.otpSignedIn()
        state.apply(snapshot(secondary), checkNotNull(state.beginBoundRefresh()))
        assertEquals(setOf(DevPeerState.Action.LIST), state.visibleActions())
        assertEquals(setOf(DevPeerState.Action.LIST), state.visibleActions(owned))
    }
    @Test fun invalidSnapshotFailsClosed() {
        assertNull(DevPeerSnapshot.fromBoundDevice(UUID.randomUUID(), devices, spaces))
        assertNull(DevPeerSnapshot.fromBoundDevice(secondary, listOf(devices[0], devices[1].copy(status = DevPeerDevice.Status.REVOKED)), spaces))
        assertNull(DevPeerSnapshot.fromBoundDevice(primary, devices + devices[0], spaces))
        assertNull(DevPeerSnapshot.fromBoundDevice(primary, devices, spaces + spaces[0]))
        assertNull(DevPeerSnapshot.fromBoundDevice(primary, listOf(devices[0].copy(status = DevPeerDevice.Status.REVOKED), devices[1]), spaces))
        assertNull(DevPeerSnapshot.fromBoundDevice(secondary, listOf(devices[0].copy(primary = false), devices[1]), spaces))
    }
    @Test fun closeReopenAndDuplicateCompletionCannotResurrectOldSnapshot() {
        val state = DevPeerState()
        state.otpSignedIn()
        val old = checkNotNull(state.beginBoundRefresh())
        assertNull(state.beginBoundRefresh())
        state.close()
        state.apply(snapshot(primary), old)
        assertEquals(DevPeerState.Phase.CLOSED, state.phase)
        assertNull(state.snapshot)
        state.otpSignedIn()
        val fresh = checkNotNull(state.beginBoundRefresh())
        state.apply(snapshot(primary), old)
        assertEquals(DevPeerState.Phase.CHECKING, state.phase)
        assertNull(state.snapshot)
        state.apply(snapshot(secondary), fresh)
        state.apply(snapshot(primary), fresh)
        assertEquals(setOf(DevPeerState.Action.LIST), state.visibleActions())
    }
    @Test fun denialErasesSnapshotAndInFlightCompletion() {
        val state = DevPeerState()
        state.otpSignedIn()
        state.apply(snapshot(primary), checkNotNull(state.beginBoundRefresh()))
        val inFlight = checkNotNull(state.beginBoundRefresh())
        assertNull(state.snapshot)
        state.unavailable()
        state.apply(snapshot(primary), inFlight)
        assertTrue(state.visibleActions().isEmpty())
        assertNull(state.snapshot)
        state.apply(null, checkNotNull(state.beginBoundRefresh()))
        assertEquals(DevPeerState.Phase.UNAVAILABLE, state.phase)
    }
}
