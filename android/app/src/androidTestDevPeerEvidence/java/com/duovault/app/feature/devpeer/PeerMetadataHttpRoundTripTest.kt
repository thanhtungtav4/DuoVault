package com.duovault.app.feature.devpeer

import android.os.Build
import androidx.test.platform.app.InstrumentationRegistry
import com.duovault.app.feature.devlogin.devOtpEmulatorAvailable
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.CookieHandler
import java.net.HttpURLConnection
import java.net.Proxy
import java.net.URL
import java.util.UUID
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** Opt-in emulator-only harness, actual peer metadata TCP, no production proof/media. */
class PeerMetadataHttpRoundTripTest {
    private class FixtureTransport(private val port: Int, private val proof: String) : DevPeerReadTransport {
        init {
            require(port in 1025..65535 && proof.length == 64 && proof.all { it in '0'..'9' || it in 'a'..'f' })
        }
        override suspend fun read(operation: DevPeerReadOperation): DevPeerReadReply = withContext(Dispatchers.IO) {
            val connection = URL("http://10.0.2.2:$port${operation.path}").openConnection(Proxy.NO_PROXY) as HttpURLConnection
            try {
                connection.instanceFollowRedirects = false
                connection.useCaches = false
                connection.connectTimeout = 5_000
                connection.readTimeout = 10_000
                connection.requestMethod = "POST"
                connection.setRequestProperty("X-Test-Peer-Proof", proof)
                // No request body or caller-supplied ID, file, path or URI.
                val status = connection.responseCode
                val body = if (status == 200) {
                    connection.inputStream.use { input ->
                        val output = ByteArrayOutputStream()
                        val bytes = ByteArray(4096)
                        while (true) {
                            val count = input.read(bytes)
                            if (count < 0) break
                            if (output.size() + count > 32_768) unavailablePeer()
                            output.write(bytes, 0, count)
                        }
                        output.toByteArray()
                    }
                } else {
                    connection.errorStream?.close()
                    ByteArray(0)
                }
                DevPeerReadReply(status, connection.contentType, connection.getHeaderField("Cache-Control"), body)
            } catch (error: CancellationException) {
                throw error
            } catch (_: Exception) {
                unavailablePeer()
            } finally {
                connection.disconnect()
            }
        }
    }

    @Test fun actualTwoMetadataSessions() = runBlocking {
        assertTrue("Only owned API29 x86_64 emulator permitted", devOtpEmulatorAvailable() &&
            Build.VERSION.SDK_INT == 29 && Build.SUPPORTED_ABIS.firstOrNull() == "x86_64")
        assertTrue("Unexpected cookie handler", CookieHandler.getDefault() == null)
        // Out-of-band synthetic capabilities written to app-private cache by
        // the explicit runner via stdin, never test APK/instrumentation argv.
        val cache = InstrumentationRegistry.getInstrumentation().targetContext.cacheDir.canonicalFile
        val config = File(cache, "duovault-peer-fixture.json")
        val input = try {
            check(config.canonicalFile.parentFile == cache && config.isFile && config.length() in 1..4096)
            config.inputStream().use { stream ->
                val output = ByteArrayOutputStream()
                val chunk = ByteArray(512)
                while (true) {
                    val count = stream.read(chunk)
                    if (count < 0) break
                    check(output.size() + count <= 4096)
                    output.write(chunk, 0, count)
                }
                output.toByteArray()
            }
        } catch (_: Exception) {
            throw AssertionError("Fixture configuration unavailable")
        }
        assertTrue("Temporary fixture configuration not cleared", config.delete())
        val obj = try { JSONObject(input.toString(Charsets.UTF_8)) } catch (_: Exception) { throw AssertionError("Fixture configuration invalid") } finally { input.fill(0) }
        try {
            check(obj.keys().asSequence().toSet() == setOf("port", "ownerProof", "memberProof", "owner", "member", "space", "joined"))
            val port = obj.getInt("port")
            val ownerProof = obj.getString("ownerProof")
            val memberProof = obj.getString("memberProof")
            val owner = UUID.fromString(obj.getString("owner"))
            val member = UUID.fromString(obj.getString("member"))
            val space = UUID.fromString(obj.getString("space"))
            val joined = obj.getBoolean("joined")
            check(owner != member && ownerProof != memberProof)
            val first = DevPeerReadClient(FixtureTransport(port, ownerProof), DevPeerAndroidCodec)
            val second = DevPeerReadClient(FixtureTransport(port, memberProof), DevPeerAndroidCodec)
            withTimeout(35_000) {
                val (o, m) = coroutineScope {
                    val left = async { first.refresh(owner) }
                    val right = async { second.refresh(member) }
                    left.await() to right.await()
                }
                assertTrue("Peer metadata scope mismatch", o.trust == DevPeerSnapshot.Trust.PRIMARY && m.trust == DevPeerSnapshot.Trust.PRIMARY &&
                    o.spaces == listOf(DevPeerSpace(space, DevPeerSpace.Role.OWNER, false)) &&
                    m.spaces == if (joined) listOf(DevPeerSpace(space, DevPeerSpace.Role.MEMBER, false)) else emptyList())
                try { first.refresh(member); fail("Wrong bound device accepted") } catch (_: DevPeerReadException) { }
                val wrong = DevPeerReadClient(FixtureTransport(port, "0".repeat(64)), DevPeerAndroidCodec)
                try { wrong.refresh(owner); fail("Forged fixture capability accepted") } catch (_: DevPeerReadException) { }
            }
        } catch (error: CancellationException) {
            throw error
        } catch (_: Exception) {
            throw AssertionError("Peer metadata fixture failed")
        }
    }
}
