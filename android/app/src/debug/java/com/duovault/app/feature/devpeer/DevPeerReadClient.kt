package com.duovault.app.feature.devpeer

import java.util.UUID
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

/** Closed metadata-only read operations, no caller URI, body or media. */
internal enum class DevPeerReadOperation(val path: String) {
    DEVICES("/v1/dev/devices/list"), SPACES("/v1/dev/spaces/list"),
}
internal class DevPeerReadReply(val status: Int, val contentType: String?, val cacheControl: String?, val body: ByteArray)
internal interface DevPeerReadTransport {
    // Future opt-in harness independently binds a device/session. No normal
    // app implementation or caller-chosen fixture authority exists here.
    suspend fun read(operation: DevPeerReadOperation): DevPeerReadReply
}
internal interface DevPeerReadCodec {
    fun devices(body: ByteArray): List<DevPeerDevice>
    fun spaces(body: ByteArray): List<DevPeerSpace>
}
internal class DevPeerReadException : Exception("unavailable")
internal fun unavailablePeer(): Nothing = throw DevPeerReadException()

internal class DevPeerReadClient(private val transport: DevPeerReadTransport, private val codec: DevPeerReadCodec) {
    suspend fun refresh(boundDevice: UUID): DevPeerSnapshot = try {
        val devices = codec.devices(check(transport.read(DevPeerReadOperation.DEVICES)))
        if (DevPeerSnapshot.fromBoundDevice(boundDevice, devices, emptyList()) == null) unavailablePeer()
        currentCoroutineContext().ensureActive()
        val spaces = codec.spaces(check(transport.read(DevPeerReadOperation.SPACES)))
        currentCoroutineContext().ensureActive()
        DevPeerSnapshot.fromBoundDevice(boundDevice, devices, spaces) ?: unavailablePeer()
    } catch (error: CancellationException) {
        throw error
    } catch (_: Exception) {
        unavailablePeer()
    }

    private fun check(reply: DevPeerReadReply): ByteArray {
        if (reply.status != 200 || reply.body.size > 32_768 ||
            !reply.contentType?.substringBefore(';').equals("application/json", ignoreCase = true) ||
            !reply.cacheControl.equals("no-store", ignoreCase = true)) unavailablePeer()
        return reply.body
    }
}
