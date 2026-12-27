package com.duovault.app.feature.devlogin

import java.util.UUID
import kotlinx.coroutines.CancellationException

/** Disposable debug transport contract only; no vault unlock or production credential storage. */
internal enum class DevOtpError { INVALID_INPUT, DENIED, UNAVAILABLE, INVALID_RESPONSE }
internal class DevOtpException(val error: DevOtpError) : Exception(error.name)
internal class DevOtpReference internal constructor(internal val value: String) {
    override fun toString() = "DevOtpReference(<redacted>)"
}
internal class DevOtpToken internal constructor(internal val value: String) {
    override fun toString() = "DevOtpToken(<redacted>)"
}
internal class DevOtpAccepted(val reference: DevOtpReference, val expiresInSeconds: Long, val resendAfterSeconds: Long)
internal class DevOtpSession(val token: DevOtpToken, val expiresAt: Long)
internal data class DevOtpStatus(val expiresAt: Long, val serverTime: Long)
internal class DevOtpRequest(
    val method: String,
    val path: String,
    val fields: Map<String, String>?,
    val bodyCap: Int,
    val token: DevOtpToken?,
)
internal class DevOtpHttpResponse(
    val status: Int,
    val contentType: String?,
    val cacheControl: String?,
    val retryAfter: String?,
    val body: ByteArray,
)
internal interface DevOtpTransport {
    suspend fun send(request: DevOtpRequest): DevOtpHttpResponse
}
internal class DevOtpAcceptedWire(val reference: String, val expires: Long, val resend: Long)
internal class DevOtpVerifiedWire(val token: String, val level: String, val expires: Long)
internal class DevOtpStatusWire(val level: String, val expires: Long, val serverTime: Long)
internal interface DevOtpCodec {
    fun accepted(body: ByteArray): DevOtpAcceptedWire
    fun verified(body: ByteArray): DevOtpVerifiedWire
    fun status(body: ByteArray): DevOtpStatusWire
}
internal class DevOtpClient(private val transport: DevOtpTransport, private val codec: DevOtpCodec) {
    suspend fun request(email: String, installationId: UUID): DevOtpAccepted {
        if (!acceptsDevOtpEmail(email)) throw DevOtpException(DevOtpError.INVALID_INPUT)
        val wire = decode(call("POST", "/v1/auth/otp/requests", mapOf(
            "email" to email, "installation_id" to installationId.toString(),
        ), 1024), 202, codec::accepted)
        if (!opaque(wire.reference) || wire.expires != 600L || wire.resend != 60L) invalidResponse()
        return DevOtpAccepted(DevOtpReference(wire.reference), wire.expires, wire.resend)
    }

    suspend fun verify(reference: DevOtpReference, code: String, installationId: UUID): DevOtpSession {
        if (!opaque(reference.value) || code.length != 6 || code.any { it !in '0'..'9' }) {
            throw DevOtpException(DevOtpError.INVALID_INPUT)
        }
        val wire = decode(call("POST", "/v1/auth/otp/verifications", mapOf(
            "login_request" to reference.value, "code" to code, "installation_id" to installationId.toString(),
        ), 512), 200, codec::verified)
        if (!opaque(wire.token) || wire.level != "otp_only" || wire.expires !in 1..MAX_DEV_OTP_EPOCH) invalidResponse()
        return DevOtpSession(DevOtpToken(wire.token), wire.expires)
    }

    suspend fun status(token: DevOtpToken): DevOtpStatus {
        val wire = decode(call("GET", "/v1/session", token = token), 200, codec::status)
        if (wire.level != "otp_only" || wire.serverTime !in 1..MAX_DEV_OTP_EPOCH || wire.expires !in 1..MAX_DEV_OTP_EPOCH || wire.expires <= wire.serverTime) invalidResponse()
        return DevOtpStatus(wire.expires, wire.serverTime)
    }

    suspend fun logout(token: DevOtpToken) {
        val response = call("DELETE", "/v1/session", token = token)
        check(response, 204)
        if (response.body.isNotEmpty()) invalidResponse()
    }

    private suspend fun call(method: String, path: String, fields: Map<String, String>? = null,
        cap: Int = 0, token: DevOtpToken? = null): DevOtpHttpResponse {
        if (token != null && !opaque(token.value)) throw DevOtpException(DevOtpError.INVALID_INPUT)
        return try {
            transport.send(DevOtpRequest(method, path, fields, cap, token)).also {
                if (it.body.size > 4096) invalidResponse()
            }
        } catch (error: CancellationException) {
            throw error
        } catch (error: DevOtpException) {
            throw error
        } catch (_: Exception) {
            throw DevOtpException(DevOtpError.UNAVAILABLE)
        }
    }

    private fun check(response: DevOtpHttpResponse, status: Int) {
        if (!response.cacheControl.equals("no-store", ignoreCase = true) || response.retryAfter != null) invalidResponse()
        when (response.status) {
            status -> return
            404 -> throw DevOtpException(DevOtpError.DENIED)
            503 -> throw DevOtpException(DevOtpError.UNAVAILABLE)
            400, 413 -> throw DevOtpException(DevOtpError.INVALID_INPUT)
            else -> invalidResponse()
        }
    }

    private fun <T> decode(response: DevOtpHttpResponse, status: Int, parser: (ByteArray) -> T): T {
        check(response, status)
        if (!response.contentType?.substringBefore(';').equals("application/json", ignoreCase = true)) invalidResponse()
        return try { parser(response.body) } catch (_: Exception) { invalidResponse() }
    }
}

// Upper bound for safe platform date formatting (UTC year 9999).
private const val MAX_DEV_OTP_EPOCH = 253402300799L
private fun opaque(value: String) = value.length == 64 && value.all { it in '0'..'9' || it in 'a'..'f' }
internal fun invalidResponse(): Nothing = throw DevOtpException(DevOtpError.INVALID_RESPONSE)

internal fun acceptsDevOtpEmail(email: String): Boolean {
    val parts = email.split('@')
    return email.length <= 254 && parts.size == 2 && parts[0].isNotEmpty() &&
        parts[1].equals("example.test", ignoreCase = true) && email.all { it.code in 33..126 }
}
