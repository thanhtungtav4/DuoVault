package com.duovault.app.feature.devlogin

import android.os.Build
import android.os.SystemClock
import java.io.ByteArrayOutputStream
import java.net.CookieHandler
import java.net.HttpURLConnection
import java.net.Proxy
import java.net.URL
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** Opt-in emulator instrumentation only. Requires an owned disposable dev stack and fake seed. */
class NativeOtpHttpRoundTripTest {
    @Test fun realNativeOtpRoundTrip() = runBlocking {
        assertTrue("Only API 29 x86_64 emulator permitted", devOtpEmulatorAvailable() &&
            Build.VERSION.SDK_INT == 29 && Build.SUPPORTED_ABIS.firstOrNull() == "x86_64")
        assertTrue("Unexpected cookie handler", CookieHandler.getDefault() == null)
        // Never read an arbitrary mailbox or email; this fixed synthetic fixture must be empty first.
        assertTrue("Fake fixture mailbox is not fresh", messages().isEmpty())
        val client = devOtpClient()
        val installationId = UUID.randomUUID()
        val accepted = client.request(EMAIL, installationId)
        assertEquals(600L, accepted.expiresInSeconds)
        assertEquals(60L, accepted.resendAfterSeconds)
        val code = waitForCode()
        val wrongCode = (if (code[0] == '0') "1" else "0") + code.substring(1)
        expectDenied { client.verify(accepted.reference, wrongCode, installationId) }
        val session = client.verify(accepted.reference, code, installationId)
        try {
            val observed = client.status(session.token)
            assertEquals(session.expiresAt, observed.expiresAt)
            assertTrue("Session expiry must be in the future", observed.expiresAt > observed.serverTime)
        } finally {
            // Client verifies a real 204 with no body and the no-store contract.
            client.logout(session.token)
        }
        expectDenied { client.status(session.token) }
        assertEquals("Unexpected fixture mail count", 1, messages().size)
    }

    private suspend fun expectDenied(operation: suspend () -> Any?) {
        try {
            operation()
            fail("Expected generic OTP denial")
        } catch (error: DevOtpException) {
            assertEquals(DevOtpError.DENIED, error.error)
        }
    }

    private suspend fun messages(): List<String> {
        val rows = mailJson("/api/v1/messages?limit=100").optJSONArray("messages")
            ?: throw AssertionError("Fake Mailpit list is invalid")
        val matching = mutableListOf<String>()
        for (index in 0 until rows.length()) {
            val row = rows.optJSONObject(index) ?: throw AssertionError("Fake Mailpit row is invalid")
            if (row.optString("Subject") != "DuetVault dev OTP") continue
            val recipients = row.optJSONArray("To") ?: throw AssertionError("Fake Mailpit recipients invalid")
            if ((0 until recipients.length()).any { recipients.optJSONObject(it)?.optString("Address") == EMAIL }) {
                val id = row.optString("ID")
                assertTrue("Unsafe fake message ID", messageId.matches(id))
                matching.add(id)
            }
        }
        return matching
    }

    private suspend fun waitForCode(): String {
        val deadline = SystemClock.elapsedRealtime() + 15_000
        while (SystemClock.elapsedRealtime() < deadline) {
            val rows = messages()
            assertTrue("Unexpected duplicate fixture email", rows.size <= 1)
            if (rows.size == 1) {
                val body = mailJson("/api/v1/message/" + rows.single()).optString("Text")
                return codePattern.find(body)?.groupValues?.get(1)
                    ?: throw AssertionError("Fake OTP mail has no six-digit code")
            }
            delay(200)
        }
        throw AssertionError("Fake OTP mail did not arrive")
    }

    // Test-only fixed Mailpit endpoint, no redirects/proxy/persistence, capped body.
    // Never log a response, message ID, OTP, session token, or original exception.
    private suspend fun mailJson(path: String): JSONObject = withContext(Dispatchers.IO) {
        assertTrue("Unexpected fixture API path", path == "/api/v1/messages?limit=100" ||
            (path.startsWith("/api/v1/message/") && messageId.matches(path.removePrefix("/api/v1/message/"))))
        val connection = try {
            URL("http://10.0.2.2:18025" + path).openConnection(Proxy.NO_PROXY) as HttpURLConnection
        } catch (_: Exception) {
            throw AssertionError("Fake Mailpit transport unavailable")
        }
        try {
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.connectTimeout = 5_000
            connection.readTimeout = 5_000
            connection.requestMethod = "GET"
            connection.setRequestProperty("Accept", "application/json")
            connection.setRequestProperty("Connection", "close")
            assertEquals("Fake Mailpit HTTP status", 200, connection.responseCode)
            assertTrue("Fake Mailpit content type", connection.contentType?.substringBefore(';') == "application/json")
            val output = ByteArrayOutputStream()
            val scratch = ByteArray(1024)
            try {
                connection.inputStream.use { input ->
                    while (true) {
                        val count = input.read(scratch)
                        if (count < 0) break
                        assertTrue("Fake Mailpit response too large", output.size() + count <= 65_536)
                        output.write(scratch, 0, count)
                    }
                }
                val bytes = output.toByteArray()
                try { JSONObject(bytes.toString(Charsets.UTF_8)) } finally { bytes.fill(0) }
            } finally { scratch.fill(0) }
        } catch (_: Exception) {
            throw AssertionError("Fake Mailpit request or JSON failed")
        } finally { connection.disconnect() }
    }

    private companion object {
        const val EMAIL = "mobile-otp@example.test"
        val messageId = Regex("[a-zA-Z0-9_-]{1,128}")
        val codePattern = Regex("Code: ([0-9]{6})")
    }
}
