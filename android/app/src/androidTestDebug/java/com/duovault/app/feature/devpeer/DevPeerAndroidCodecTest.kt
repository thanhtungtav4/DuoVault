package com.duovault.app.feature.devpeer

import java.util.UUID
import org.junit.Assert.*
import org.junit.Test

/** Actual Android JsonReader test; compile is not execution evidence. */
class DevPeerAndroidCodecTest {
    private val id = "11111111-2222-4333-8444-555555555555"
    private val row = """{"space_id":"$id","role":"owner","locked":false}"""
    private fun bytes(s: String) = s.toByteArray(Charsets.UTF_8)
    @Test fun exactDeviceAndSpaceWire() {
        val d = DevPeerAndroidCodec.devices(bytes("""{"devices":[{"device_id":"$id","status":"active","primary":true}]}""")).single()
        assertEquals(UUID.fromString(id), d.id); assertTrue(d.primary)
        val s = DevPeerAndroidCodec.spaces(bytes("""{"spaces":[$row]}""")).single()
        assertEquals(DevPeerSpace.Role.OWNER, s.role); assertFalse(s.locked)
    }
    @Test fun rejectsCoercionDuplicateExtraAndTrailing() {
        val bad = listOf(row.replace("false", "0"), row.replace("false", "\"false\""), row.replace("owner", "other"),
            row.dropLast(1) + ",\"locked\":true}", row.dropLast(1) + ",\"extra\":true}", row.replace("locked", "lock\\u0065d"))
        bad.forEach { assertThrows(Exception::class.java) { DevPeerAndroidCodec.spaces(bytes("""{"spaces":[$it]}""")) } }
        assertThrows(Exception::class.java) { DevPeerAndroidCodec.spaces(bytes("""{"spaces":[],"spaces":[$row]}""")) }
        assertThrows(Exception::class.java) { DevPeerAndroidCodec.spaces(bytes("""{"spaces":[$row]} {}""")) }
        assertThrows(Exception::class.java) { DevPeerAndroidCodec.spaces(ByteArray(32_769)) }
    }
}
