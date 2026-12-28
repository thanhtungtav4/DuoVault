package com.duovault.app.feature.devpeer

import java.util.UUID
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class DevPeerReadClientTest {
    private val id = UUID.randomUUID()
    private val space = UUID.randomUUID()
    private val codec = object : DevPeerReadCodec {
        override fun devices(body: ByteArray) = listOf(DevPeerDevice(id, DevPeerDevice.Status.ACTIVE, true))
        override fun spaces(body: ByteArray) = listOf(DevPeerSpace(space, DevPeerSpace.Role.OWNER, false))
    }
    private class Transport(private val replies: MutableList<DevPeerReadReply>) : DevPeerReadTransport {
        val calls = mutableListOf<DevPeerReadOperation>()
        override suspend fun read(operation: DevPeerReadOperation): DevPeerReadReply {
            calls += operation
            return replies.removeAt(0)
        }
    }
    private fun reply(status: Int = 200, cache: String? = "no-store", count: Int = 0) =
        DevPeerReadReply(status, "application/json", cache, ByteArray(count))
    @Test fun fixedRoutesAndBoundDeviceOnly() = runBlocking {
        val transport = Transport(mutableListOf(reply(), reply()))
        val value = DevPeerReadClient(transport, codec).refresh(id)
        assertEquals(DevPeerSnapshot.Trust.PRIMARY, value.trust)
        assertEquals(listOf(space), value.spaces.map { it.id })
        assertEquals(listOf("/v1/dev/devices/list", "/v1/dev/spaces/list"), transport.calls.map { it.path })
    }
    @Test fun multipleFailuresAreGenericAndNoSecondRead() = runBlocking {
        for (bad in listOf(reply(404), reply(503), reply(cache = null), reply(count = 32_769))) {
            val transport = Transport(mutableListOf(bad))
            try {
                DevPeerReadClient(transport, codec).refresh(id)
                fail("accepted")
            } catch (error: DevPeerReadException) {
                assertEquals("unavailable", error.message)
            }
            assertEquals(listOf(DevPeerReadOperation.DEVICES), transport.calls)
        }
    }
    @Test fun unrelatedDeviceCannotCreateSnapshot() = runBlocking {
        val transport = Transport(mutableListOf(reply(), reply()))
        try {
            DevPeerReadClient(transport, codec).refresh(UUID.randomUUID())
            fail("accepted")
        } catch (_: DevPeerReadException) { }
        assertEquals(listOf(DevPeerReadOperation.DEVICES), transport.calls)
    }
}
