package com.duovault.app.feature.devlogin

import java.util.UUID
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class DevOtpClientTest {
    private val reference = "1a".repeat(32)
    private val token = "2b".repeat(32)
    private val installation = UUID.randomUUID()
    private inner class Fixture : DevOtpTransport, DevOtpCodec {
        val requests = mutableListOf<DevOtpRequest>()
        val replies = ArrayDeque<DevOtpHttpResponse>()
        var level = "otp_only"
        var ref = reference
        var expiry = 1234567890L
        override suspend fun send(request: DevOtpRequest): DevOtpHttpResponse { requests.add(request); return replies.removeFirst() }
        override fun accepted(body: ByteArray) = DevOtpAcceptedWire(ref, 600, 60)
        override fun verified(body: ByteArray) = DevOtpVerifiedWire(token, level, expiry)
        override fun status(body: ByteArray) = DevOtpStatusWire(level, expiry, 1234567880)
        fun reply(code: Int, body: ByteArray = byteArrayOf(), cache: String? = "no-store", retry: String? = null) {
            replies.add(DevOtpHttpResponse(code, "application/json", cache, retry, body))
        }
        fun client() = DevOtpClient(this, this)
    }
    private suspend fun denied(expected: DevOtpError, block: suspend () -> Unit) {
        try { block(); fail("expected failure") } catch (error: DevOtpException) { assertEquals(expected, error.error) }
    }

    @Test fun exactWireAndLogout() = runBlocking {
        val f = Fixture()
        f.reply(202); f.reply(200); f.reply(200); f.reply(503); f.reply(204)
        val client = f.client()
        val accepted = client.request("fake@example.test", installation)
        assertEquals(60L, accepted.resendAfterSeconds)
        assertFalse(accepted.reference.toString().contains(reference))
        val session = client.verify(accepted.reference, "123456", installation)
        assertFalse(session.token.toString().contains(token))
        assertEquals(DevOtpStatus(1234567890, 1234567880), client.status(session.token))
        denied(DevOtpError.UNAVAILABLE) { client.logout(session.token) }
        client.logout(session.token)
        assertEquals(listOf("POST", "POST", "GET", "DELETE", "DELETE"), f.requests.map { it.method })
        assertEquals(listOf("/v1/auth/otp/requests", "/v1/auth/otp/verifications", "/v1/session", "/v1/session", "/v1/session"), f.requests.map { it.path })
        assertEquals(mapOf("email" to "fake@example.test", "installation_id" to installation.toString()), f.requests[0].fields)
        assertEquals(mapOf("login_request" to reference, "code" to "123456", "installation_id" to installation.toString()), f.requests[1].fields)
        assertTrue(f.requests.take(2).all { it.token == null })
        assertTrue(f.requests.drop(2).all { it.fields == null && it.token?.value == token })
    }
    @Test fun rejectInputsWithoutTransport() = runBlocking {
        val f = Fixture()
        val client = f.client()
        for (email in listOf("real@example.com", "fake@example.test.invalid", "@example.test", "a@b@example.test")) {
            denied(DevOtpError.INVALID_INPUT) { client.request(email, installation) }
        }
        for (code in listOf("12345", "1234567", "abcdef", "１２３４５６")) {
            denied(DevOtpError.INVALID_INPUT) { client.verify(DevOtpReference(reference), code, installation) }
        }
        denied(DevOtpError.INVALID_INPUT) { client.verify(DevOtpReference("bad"), "123456", installation) }
        denied(DevOtpError.INVALID_INPUT) { client.status(DevOtpToken("bad")) }
        denied(DevOtpError.INVALID_INPUT) { client.logout(DevOtpToken("bad")) }
        assertTrue(f.requests.isEmpty())
    }
    @Test fun rejectInvalidResponsesAndScopeEscalation() = runBlocking {
        val f = Fixture()
        val client = f.client()
        f.reply(202, ByteArray(4097)); f.reply(202, cache = null); f.reply(202)
        denied(DevOtpError.INVALID_RESPONSE) { client.request("fake@example.test", installation) }
        denied(DevOtpError.INVALID_RESPONSE) { client.request("fake@example.test", installation) }
        f.ref = "bad"
        denied(DevOtpError.INVALID_RESPONSE) { client.request("fake@example.test", installation) }
        f.level = "trusted_device"; f.reply(200)
        denied(DevOtpError.INVALID_RESPONSE) { client.verify(DevOtpReference(reference), "123456", installation) }
        f.level = "otp_only"; f.expiry = 1234567880; f.reply(200)
        denied(DevOtpError.INVALID_RESPONSE) { client.status(DevOtpToken(token)) }
        f.expiry = Long.MAX_VALUE; f.reply(200)
        denied(DevOtpError.INVALID_RESPONSE) { client.status(DevOtpToken(token)) }
        f.reply(200)
        denied(DevOtpError.INVALID_RESPONSE) { client.verify(DevOtpReference(reference), "123456", installation) }
    }
    @Test fun malformedLogoutAndGenericDenial() = runBlocking {
        val f = Fixture()
        val client = f.client()
        f.reply(404); f.reply(204, byteArrayOf(1)); f.reply(503, retry = "1")
        denied(DevOtpError.DENIED) { client.verify(DevOtpReference(reference), "123456", installation) }
        denied(DevOtpError.INVALID_RESPONSE) { client.logout(DevOtpToken(token)) }
        denied(DevOtpError.INVALID_RESPONSE) { client.logout(DevOtpToken(token)) }
        assertEquals(3, f.requests.size)
    }
}
