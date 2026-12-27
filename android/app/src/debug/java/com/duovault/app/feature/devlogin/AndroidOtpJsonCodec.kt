package com.duovault.app.feature.devlogin

import android.util.JsonReader
import android.util.JsonToken
import android.util.JsonWriter
import java.io.StringReader
import java.io.StringWriter
import java.nio.ByteBuffer

/** Uses the platform JSON streaming parser, no new library or lenient coercion. */
internal object AndroidOtpJsonCodec : DevOtpCodec {
    fun encode(fields: Map<String, String>): ByteArray {
        val buffer = StringWriter()
        JsonWriter(buffer).use { writer ->
            writer.beginObject()
            fields.forEach { (key, value) -> writer.name(key).value(value) }
            writer.endObject()
        }
        return buffer.toString().toByteArray(Charsets.UTF_8)
    }

    override fun accepted(body: ByteArray) = read(body) { reader ->
        val fields = objectFields(reader, setOf("login_request"), setOf("expires_in_seconds", "resend_after_seconds"))
        DevOtpAcceptedWire(fields.string("login_request"), fields.long("expires_in_seconds"), fields.long("resend_after_seconds"))
    }

    override fun verified(body: ByteArray) = read(body) { reader ->
        var token: String? = null
        var session: Map<String, Any>? = null
        reader.beginObject()
        while (reader.hasNext()) {
            when (reader.nextName()) {
                "session_token" -> { if (token != null) invalidResponse(); token = string(reader) }
                "session" -> {
                    if (session != null) invalidResponse()
                    session = objectFields(reader, setOf("level"), setOf("expires_at"))
                }
                else -> invalidResponse()
            }
        }
        reader.endObject()
        val fields = session ?: invalidResponse()
        DevOtpVerifiedWire(token ?: invalidResponse(), fields.string("level"), fields.long("expires_at"))
    }

    override fun status(body: ByteArray) = read(body) { reader ->
        val fields = objectFields(reader, setOf("level"), setOf("expires_at", "server_time"))
        DevOtpStatusWire(fields.string("level"), fields.long("expires_at"), fields.long("server_time"))
    }

    private fun <T> read(body: ByteArray, parser: (JsonReader) -> T): T {
        if (body.size > 4096) invalidResponse()
        val text = Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(body)).toString()
        return JsonReader(StringReader(text)).use { reader ->
            reader.isLenient = false
            val value = parser(reader)
            if (reader.peek() != JsonToken.END_DOCUMENT) invalidResponse()
            value
        }
    }

    private fun objectFields(reader: JsonReader, strings: Set<String>, numbers: Set<String>): Map<String, Any> {
        val fields = mutableMapOf<String, Any>()
        reader.beginObject()
        while (reader.hasNext()) {
            val key = reader.nextName()
            if (fields.containsKey(key)) invalidResponse()
            fields[key] = when (key) {
                in strings -> string(reader)
                in numbers -> number(reader)
                else -> invalidResponse()
            }
        }
        reader.endObject()
        if (fields.keys != strings + numbers) invalidResponse()
        return fields
    }

    private fun string(reader: JsonReader): String {
        if (reader.peek() != JsonToken.STRING) invalidResponse()
        return reader.nextString()
    }
    private fun number(reader: JsonReader): Long {
        if (reader.peek() != JsonToken.NUMBER) invalidResponse()
        val text = reader.nextString()
        if (text.isEmpty() || text.any { it !in '0'..'9' }) invalidResponse()
        return text.toLongOrNull() ?: invalidResponse()
    }
    private fun Map<String, Any>.string(key: String) = get(key) as? String ?: invalidResponse()
    private fun Map<String, Any>.long(key: String) = get(key) as? Long ?: invalidResponse()
}
