package com.duovault.app.feature.devlogin

import org.junit.Assert.*
import org.junit.Test

/** Actual Android platform codec; run on an API 29+ test emulator, not the mockable JVM android.jar. */
class AndroidOtpJsonCodecTest {
    private val ref = "1a".repeat(32)
    private val token = "2b".repeat(32)
    private fun bytes(value: String) = value.toByteArray(Charsets.UTF_8)
    @Test fun exactWireObjects() {
        val accepted = AndroidOtpJsonCodec.accepted(bytes("""{"login_request":"$ref","expires_in_seconds":600,"resend_after_seconds":60}"""))
        assertEquals(ref, accepted.reference); assertEquals(600L, accepted.expires); assertEquals(60L, accepted.resend)
        val verified = AndroidOtpJsonCodec.verified(bytes("""{"session_token":"$token","session":{"level":"otp_only","expires_at":1234567890}}"""))
        assertEquals(token, verified.token); assertEquals("otp_only", verified.level)
        val status = AndroidOtpJsonCodec.status(bytes("""{"level":"otp_only","expires_at":1234567890,"server_time":1234567880}"""))
        assertEquals(1234567880L, status.serverTime)
    }
    @Test fun rejectCoercionExtrasDuplicateMissingAndTrailing() {
        val valid = """{"login_request":"$ref","expires_in_seconds":600,"resend_after_seconds":60}"""
        val bad = listOf(valid.replace("600", "\"600\""), valid.replace("600", "6e2"),
            valid.dropLast(1) + ",\"extra\":true}", valid.dropLast(1) + ",\"expires_in_seconds\":600}",
            """{"login_request":"$ref","expires_in_seconds":600}""", "$valid {}")
        bad.forEach { reply -> assertThrows(Exception::class.java) { AndroidOtpJsonCodec.accepted(bytes(reply)) } }
        assertThrows(Exception::class.java) { AndroidOtpJsonCodec.verified(bytes("""{"session_token":"$token","session":{"level":"otp_only","expires_at":123,"extra":true}}""")) }
        assertThrows(Exception::class.java) { AndroidOtpJsonCodec.status(byteArrayOf(0xc3.toByte(), 0x28)) }
    }
    @Test fun cleartextRestrictedToEmulatorBridge() {
        val policy = android.security.NetworkSecurityPolicy.getInstance()
        assertTrue(policy.isCleartextTrafficPermitted("10.0.2.2"))
        assertFalse(policy.isCleartextTrafficPermitted("127.0.0.1"))
        assertFalse(policy.isCleartextTrafficPermitted("example.test"))
    }
    @Test fun outboundJsonEscaping() {
        val result = org.json.JSONObject(String(AndroidOtpJsonCodec.encode(mapOf("email" to "a\"b@example.test")), Charsets.UTF_8))
        assertEquals("a\"b@example.test", result.getString("email"))
        assertEquals(1, result.length())
    }
}
