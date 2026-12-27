package com.duovault.app.feature.devlogin

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.junit.Assert.*
import org.junit.Test

class DevOtpViewModelTest {
    private class Fixture : DevOtpTransport, DevOtpCodec {
        val requests = mutableListOf<DevOtpRequest>()
        val replies = ArrayDeque<DevOtpHttpResponse>()
        var held: CompletableDeferred<DevOtpHttpResponse>? = null
        override suspend fun send(request: DevOtpRequest): DevOtpHttpResponse {
            requests.add(request)
            val pending = held
            if (pending != null) { held = null; return withContext(NonCancellable) { pending.await() } }
            return replies.removeFirst()
        }
        override fun accepted(body: ByteArray) = DevOtpAcceptedWire("1a".repeat(32), 600, 60)
        override fun verified(body: ByteArray) = DevOtpVerifiedWire("2b".repeat(32), "otp_only", 1234567890)
        override fun status(body: ByteArray) = DevOtpStatusWire("otp_only", 1234567890, 1234567880)
        fun reply(code: Int) = DevOtpHttpResponse(code, "application/json", "no-store", null, byteArrayOf())
        fun push(vararg codes: Int) { codes.forEach { replies.add(reply(it)) } }
        fun client() = DevOtpClient(this, this)
    }

    @Test fun sessionAndServerConfirmedLogout() = runBlocking {
        val f = Fixture(); f.push(202, 200, 200, 503, 204)
        val model = DevOtpViewModel(f.client(), { 1000L }, { true }, this)
        assertEquals(DevOtpPhase.CLOSED, model.state.value.phase)
        model.open()
        model.request(" fake@example.test ")!!.join()
        assertEquals(DevOtpPhase.CODE, model.state.value.phase)
        assertEquals(DevOtpNotice.ACCEPTED, model.state.value.notice)
        assertNull(model.resend())
        model.verify("123456")!!.join()
        assertEquals(DevOtpPhase.SESSION, model.state.value.phase)
        model.refreshStatus()!!.join()
        assertEquals(1234567880L, model.state.value.serverTime)
        model.logout()!!.join()
        assertEquals(DevOtpPhase.SESSION, model.state.value.phase)
        assertEquals(DevOtpNotice.UNAVAILABLE, model.state.value.notice)
        model.logout()!!.join()
        assertEquals(DevOtpPhase.EMAIL, model.state.value.phase)
        assertEquals(DevOtpNotice.LOGGED_OUT, model.state.value.notice)
        assertNull(model.state.value.expiresAt)
        assertEquals(listOf("POST", "POST", "GET", "DELETE", "DELETE"), f.requests.map { it.method })
    }

    @Test fun fakeOnlyCooldownStableInstallationAndEmulatorGate() = runBlocking {
        val f = Fixture(); f.push(202, 202, 202)
        var now = 1000L
        var available = false
        val model = DevOtpViewModel(f.client(), { now }, { available }, this)
        model.open(); assertEquals(DevOtpPhase.CLOSED, model.state.value.phase)
        available = true; model.open()
        assertNull(model.request("real@example.com"))
        assertEquals(DevOtpNotice.INVALID_INPUT, model.state.value.notice)
        model.request("fake@example.test")!!.join()
        assertEquals(60L, model.resendSecondsRemaining())
        now += 59_000; assertNull(model.resend())
        now += 1000; model.resend()!!.join()
        model.close(); model.open(); model.request("fake@example.test")!!.join()
        assertEquals(3, f.requests.size)
        assertTrue(f.requests.all { it.fields?.get("email") == "fake@example.test" })
        assertEquals(1, f.requests.map { it.fields?.get("installation_id") }.toSet().size)
    }

    @Test fun closeInvalidatesLateVerification() = runBlocking {
        val f = Fixture(); f.push(202)
        val model = DevOtpViewModel(f.client(), { 1000L }, { true }, this)
        model.open(); model.request("fake@example.test")!!.join()
        val pending = CompletableDeferred<DevOtpHttpResponse>(); f.held = pending
        val job = model.verify("123456")!!
        assertTrue(model.state.value.busy)
        assertNull(model.verify("123456"))
        model.close()
        assertEquals(DevOtpPhase.CLOSED, model.state.value.phase)
        assertFalse(model.state.value.busy)
        model.open()
        pending.complete(f.reply(200)); job.join()
        assertEquals(DevOtpPhase.EMAIL, model.state.value.phase)
        assertNull(model.state.value.expiresAt)
        assertNull(model.refreshStatus()); assertNull(model.logout())
        assertEquals(2, f.requests.size)
    }

    @Test fun cancelledCurrentRequestClearsBusyWithoutAcceptingReply() = runBlocking {
        val f = Fixture()
        val model = DevOtpViewModel(f.client(), { 1000L }, { true }, this)
        model.open()
        val pending = CompletableDeferred<DevOtpHttpResponse>(); f.held = pending
        val job = model.request("fake@example.test")!!
        job.cancel(); pending.complete(f.reply(202)); job.join()
        assertEquals(DevOtpPhase.EMAIL, model.state.value.phase)
        assertFalse(model.state.value.busy)
        assertEquals(DevOtpNotice.UNAVAILABLE, model.state.value.notice)
        assertNull(model.verify("123456"))
    }

    @Test fun logoutDenialForgetsLocalSessionWithoutClaimingLogout() = runBlocking {
        val f = Fixture(); f.push(202, 200, 404)
        val model = DevOtpViewModel(f.client(), { 1000L }, { true }, this)
        model.open(); model.request("fake@example.test")!!.join(); model.verify("123456")!!.join(); model.logout()!!.join()
        assertEquals(DevOtpPhase.EMAIL, model.state.value.phase)
        assertEquals(DevOtpNotice.SESSION_UNAVAILABLE, model.state.value.notice)
        assertNull(model.state.value.expiresAt); assertNull(model.logout()); assertNull(model.refreshStatus())
    }

    @Test fun statusDenialForgetsLocalSessionWithoutClaimingLogout() = runBlocking {
        val f = Fixture(); f.push(202, 200, 404)
        val model = DevOtpViewModel(f.client(), { 1000L }, { true }, this)
        model.open(); model.request("fake@example.test")!!.join(); model.verify("123456")!!.join(); model.refreshStatus()!!.join()
        assertEquals(DevOtpPhase.EMAIL, model.state.value.phase)
        assertEquals(DevOtpNotice.SESSION_UNAVAILABLE, model.state.value.notice)
        assertNull(model.state.value.expiresAt); assertNull(model.logout())
    }
}
