package com.duovault.app.feature.devpeer

import android.util.JsonReader
import android.util.JsonToken
import java.io.StringReader
import java.nio.ByteBuffer
import java.util.UUID

/** Strict Android platform parser; rejects duplicate/unknown fields and coercion. */
internal object DevPeerAndroidCodec : DevPeerReadCodec {
    override fun devices(body: ByteArray) = rows(body, "devices", setOf("device_id", "status", "primary")) { row ->
        DevPeerDevice(uuid(row["device_id"]), when (row["status"]) {
            "active" -> DevPeerDevice.Status.ACTIVE
            "revoked" -> DevPeerDevice.Status.REVOKED
            else -> unavailablePeer()
        }, row["primary"] as? Boolean ?: unavailablePeer())
    }
    override fun spaces(body: ByteArray) = rows(body, "spaces", setOf("space_id", "role", "locked")) { row ->
        DevPeerSpace(uuid(row["space_id"]), when (row["role"]) {
            "owner" -> DevPeerSpace.Role.OWNER
            "member" -> DevPeerSpace.Role.MEMBER
            else -> unavailablePeer()
        }, row["locked"] as? Boolean ?: unavailablePeer())
    }

    private fun <T> rows(body: ByteArray, root: String, keys: Set<String>, decode: (Map<String, Any>) -> T): List<T> {
        if (body.size > 32_768) unavailablePeer()
        val text = Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(body)).toString()
        if ('\\' in text || text.any { it.code >= 128 }) unavailablePeer()
        return JsonReader(StringReader(text)).use { reader ->
            reader.isLenient = false
            reader.beginObject()
            if (!reader.hasNext() || reader.nextName() != root) unavailablePeer()
            reader.beginArray()
            val entries = mutableListOf<T>()
            while (reader.hasNext()) {
                if (entries.size >= 256) unavailablePeer()
                reader.beginObject()
                val row = mutableMapOf<String, Any>()
                while (reader.hasNext()) {
                    val name = reader.nextName()
                    if (name !in keys || name in row) unavailablePeer()
                    row[name] = when (reader.peek()) {
                        JsonToken.STRING -> reader.nextString()
                        JsonToken.BOOLEAN -> reader.nextBoolean()
                        else -> unavailablePeer()
                    }
                }
                reader.endObject()
                if (row.keys != keys) unavailablePeer()
                entries += decode(row)
            }
            reader.endArray()
            if (reader.hasNext()) unavailablePeer()
            reader.endObject()
            if (reader.peek() != JsonToken.END_DOCUMENT) unavailablePeer()
            entries.toList()
        }
    }
    private fun uuid(value: Any?): UUID {
        val text = value as? String ?: unavailablePeer()
        if (text.length != 36) unavailablePeer()
        val id = try { UUID.fromString(text) } catch (_: IllegalArgumentException) { unavailablePeer() }
        if (!id.toString().equals(text, ignoreCase = true) || id == UUID(0, 0)) unavailablePeer()
        return id
    }
}
