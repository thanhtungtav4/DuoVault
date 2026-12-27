package com.duovault.app.feature.devlogin

import android.os.Build
import java.net.CookieHandler
import java.net.HttpURLConnection
import java.net.Proxy
import java.net.URL
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Unreachable outside the debug source set; actual emulator only, fixed host bridge. */
private class DevOtpEmulatorTransport : DevOtpTransport {
    override suspend fun send(request: DevOtpRequest): DevOtpHttpResponse = withContext(Dispatchers.IO) {
        if (!devOtpEmulatorAvailable() || CookieHandler.getDefault() != null) {
            throw DevOtpException(DevOtpError.UNAVAILABLE)
        }
        if ((request.method to request.path) !in setOf(
            "POST" to "/v1/auth/otp/requests", "POST" to "/v1/auth/otp/verifications",
            "GET" to "/v1/session", "DELETE" to "/v1/session",
        )) throw DevOtpException(DevOtpError.INVALID_INPUT)
        val connection = URL("http://10.0.2.2:18080" + request.path).openConnection(Proxy.NO_PROXY) as HttpURLConnection
        try {
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.connectTimeout = 10_000
            connection.readTimeout = 10_000
            connection.requestMethod = request.method
            connection.setRequestProperty("Accept", "application/json")
            connection.setRequestProperty("Cache-Control", "no-store")
            connection.setRequestProperty("Connection", "close")
            request.token?.let { connection.setRequestProperty("Authorization", "Bearer " + it.value) }
            request.fields?.let {
                val body = AndroidOtpJsonCodec.encode(it)
                try {
                    if (body.size > request.bodyCap) throw DevOtpException(DevOtpError.INVALID_INPUT)
                    connection.setRequestProperty("Content-Type", "application/json")
                    connection.doOutput = true
                    connection.setFixedLengthStreamingMode(body.size)
                    connection.outputStream.use { stream -> stream.write(body) }
                } finally { body.fill(0) }
            }
            val status = connection.responseCode
            val body = java.io.ByteArrayOutputStream()
            val input = if (status >= 400) connection.errorStream else connection.inputStream
            input?.use { stream ->
                val buffer = ByteArray(1024)
                try {
                    while (true) {
                        val count = stream.read(buffer)
                        if (count < 0) break
                        if (body.size() + count > 4096) invalidResponse()
                        body.write(buffer, 0, count)
                    }
                } finally { buffer.fill(0) }
            }
            DevOtpHttpResponse(status, connection.contentType, connection.getHeaderField("Cache-Control"),
                connection.getHeaderField("Retry-After"), body.toByteArray())
        } finally { connection.disconnect() }
    }
}

internal fun devOtpClient() = DevOtpClient(DevOtpEmulatorTransport(), AndroidOtpJsonCodec)

internal fun devOtpEmulatorAvailable() = Build.HARDWARE in setOf("ranchu", "goldfish")
