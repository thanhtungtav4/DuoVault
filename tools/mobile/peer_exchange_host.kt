// Standalone Kotlin/JNA host ONLY. Never a source of the Android executable.
import com.google.gson.Gson
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.sun.jna.NativeLibrary
import java.io.File
import java.net.HttpURLConnection
import java.net.Proxy
import java.net.URI
import java.nio.ByteBuffer
import java.util.UUID
import uniffi.duovault_vault_dev.DevPeerFixtureOwner
import uniffi.duovault_vault_dev.DevPeerFixtureRecipient

private val gson = Gson()
private fun idBytes(id: UUID): ByteArray = ByteBuffer.allocate(16)
    .putLong(id.mostSignificantBits).putLong(id.leastSignificantBits).array()
private fun ints(bytes: ByteArray) = bytes.map { it.toInt() and 255 }
private fun json(vararg entries: Pair<String, Any>): ByteArray = gson.toJson(mapOf(*entries)).toByteArray(Charsets.UTF_8)
private fun checkedJson(bytes: ByteArray, vararg fields: String): JsonObject {
    val value = JsonParser.parseString(bytes.toString(Charsets.UTF_8))
    require(value.isJsonObject)
    val obj = value.asJsonObject
    require(obj.keySet() == fields.toSet())
    return obj
}
private fun uuid(obj: JsonObject, key: String): UUID = UUID.fromString(obj.get(key).asString)
private fun proof(obj: JsonObject): List<Int> = obj.getAsJsonArray("proof").map { item ->
    require(item.isJsonPrimitive && item.asJsonPrimitive.isNumber)
    val number = item.asInt
    require(number in 0..255 && item.asString == number.toString())
    number
}.also { require(it.size == 32) }
private class FixtureHttp(private val port: Int, private val token: String) {
    init { require(port in 1025..65535 && token.matches(Regex("[0-9a-f]{64}"))) }
    fun request(path: String, body: ByteArray, expected: Int, limit: Int = 4096, put: Boolean = false, ciphertext: Boolean = false): ByteArray {
        require(path.matches(Regex("/v1/dev/(upload|read)/[a-z0-9/-]+")))
        require(body.size <= 131_072 && limit in 1..131_072)
        val url = URI("http", null, "127.0.0.1", port, path, null, null).toURL()
        val c = url.openConnection(Proxy.NO_PROXY) as HttpURLConnection
        try {
            c.instanceFollowRedirects = false
            c.useCaches = false
            c.connectTimeout = 5000; c.readTimeout = 10000
            c.requestMethod = if (put) "PUT" else "POST"
            c.setRequestProperty("Authorization", "Bearer $token")
            c.setRequestProperty("Content-Type", if (put) "application/octet-stream" else "application/json")
            c.doOutput = true
            c.setFixedLengthStreamingMode(body.size)
            c.outputStream.use { it.write(body) }
            require(c.responseCode == expected && c.getHeaderField("Cache-Control") == "no-store")
            val stream = if (expected >= 400) c.errorStream else c.inputStream
            val reply = stream?.use { it.readNBytes(limit + 1) } ?: ByteArray(0)
            require(reply.size <= limit)
            if (expected == 204) require(reply.isEmpty())
            if (ciphertext) {
                if (expected == 200) {
                    require(c.getHeaderField("Content-Type") == "application/octet-stream")
                    require(c.getHeaderField("Content-Length") == reply.size.toString())
                } else require(reply.isEmpty())
            }
            return reply
        } finally { c.disconnect() }
    }
}

private fun env(name: String): String = requireNotNull(System.getenv(name))
private fun envId(name: String): UUID = UUID.fromString(env(name))
private fun envPort(name: String): Int = env(name).toInt()

fun main() {
    try {
        val expectedLibrary = File(requireNotNull(System.getProperty("duetvault.fixture.library"))).canonicalFile
        require(expectedLibrary.isFile && NativeLibrary.getInstance("duovault_vault_dev").file.canonicalFile == expectedLibrary)
        val actor = envId("DUETVAULT_PEER_OWNER_DEVICE")
        val member = envId("DUETVAULT_PEER_MEMBER_DEVICE")
        val space = envId("DUETVAULT_PEER_SPACE")
        val upload = envId("DUETVAULT_PEER_UPLOAD_ID")
        val objectId = envId("DUETVAULT_PEER_OBJECT_ID")
        val version = env("DUETVAULT_PEER_MEMBERSHIP_VERSION").toULong()
        require(actor != member && version > 0u)
        val ownerProof = env("DUETVAULT_PEER_UPLOAD_PROOF")
        val memberProof = env("DUETVAULT_PEER_READ_MEMBER_PROOF")
        val proxyProof = env("DUETVAULT_PEER_READ_PROXY_PROOF")
        require(setOf(ownerProof,memberProof,proxyProof).size == 3)
        val app = FixtureHttp(envPort("DUETVAULT_PEER_UPLOAD_APP_PORT"),ownerProof)
        val badApp = FixtureHttp(envPort("DUETVAULT_PEER_UPLOAD_APP_PORT"),"0".repeat(64))
        val broker = FixtureHttp(envPort("DUETVAULT_PEER_UPLOAD_BROKER_PORT"),ownerProof)
        val read = FixtureHttp(envPort("DUETVAULT_PEER_READ_APP_PORT"),memberProof)
        val badRead = FixtureHttp(envPort("DUETVAULT_PEER_READ_APP_PORT"),"0".repeat(64))
        val proxy = FixtureHttp(envPort("DUETVAULT_PEER_READ_PROXY_PORT"),proxyProof)
        DevPeerFixtureOwner(idBytes(actor),idBytes(space),1u,idBytes(objectId),version).use { owner ->
            DevPeerFixtureRecipient(idBytes(member),idBytes(actor),owner.publicIdentity(),idBytes(space),1u,idBytes(objectId),version).use { recipient ->
                val grant = owner.grantForPeer(recipient.publicIdentity(),idBytes(member))
                owner.image().use { image ->
                    val cipher = image.ciphertext()
                    val digest = image.ciphertextDigest()
                    require(cipher.isNotEmpty() && cipher.size <= 131_072 && digest.size == 32 && image.authenticSyntheticImage(cipher))
                    val reserve = json("space" to space.toString(), "upload" to upload.toString(), "item" to UUID.randomUUID().toString(), "operation" to UUID.randomUUID().toString(), "objects" to listOf(mapOf("id" to objectId.toString(), "kind" to "original", "size" to cipher.size, "digest" to ints(digest))))
                    val ticket = UUID.randomUUID()
                    val issue = json("ticket" to ticket.toString(), "object" to objectId.toString(), "part" to 0, "offset" to 0, "size" to cipher.size, "digest" to ints(digest))
                    badApp.request("/v1/dev/upload/reserve",reserve,404)
                    app.request("/v1/dev/upload/reserve",reserve,204)
                    val manifest = json("object" to objectId.toString())
                    badApp.request("/v1/dev/upload/manifest",manifest,404)
                    val version = checkedJson(app.request("/v1/dev/upload/manifest",manifest,200),"manifest_version")["manifest_version"].asLong
                    require(version > 0)
                    val commit = json("space_id" to space.toString(), "upload_id" to upload.toString(), "operation_id" to UUID.randomUUID().toString(), "expected_manifest_version" to version)
                    app.request("/v1/dev/upload/commit",commit,404)
                    app.request("/v1/dev/upload/issue",issue,204)
                    broker.request("/v1/dev/upload/parts/$ticket",cipher,204,put=true)
                    broker.request("/v1/dev/upload/parts/$ticket",cipher,404,put=true)
                    broker.request("/v1/dev/upload/complete/$objectId",ByteArray(0),204)
                    val refreshed = checkedJson(app.request("/v1/dev/upload/manifest",manifest,200),"manifest_version")["manifest_version"].asLong
                    require(refreshed == version)
                    app.request("/v1/dev/upload/commit",commit,204)
                    app.request("/v1/dev/upload/commit",commit,204)
                    val leaseRequest = json("space" to space.toString())
                    badRead.request("/v1/dev/read/lease",leaseRequest,404)
                    val lease = checkedJson(read.request("/v1/dev/read/lease",leaseRequest,200),"lease","view_session","expires","renew_after","absolute_deadline")
                    val ticketReply = checkedJson(read.request("/v1/dev/read/ticket",json("space" to space.toString(),"lease" to uuid(lease,"lease").toString(),"object" to objectId.toString(),"start" to 0,"len" to cipher.size,"prefetch" to false),200),"ticket","expires","start","len")
                    require(ticketReply["start"].asInt == 0 && ticketReply["len"].asInt == cipher.size)
                    val readTicket = uuid(ticketReply,"ticket")
                    val challengeRequest = json("ticket" to readTicket.toString())
                    val challenge = checkedJson(read.request("/v1/dev/read/challenge",challengeRequest,200),"challenge","proof","expires")
                    proof(challenge)
                    val wrong = json("challenge" to uuid(challenge,"challenge").toString(),"proof" to List(32){0},"start" to 0,"len" to cipher.size)
                    proxy.request("/v1/dev/read/$readTicket",wrong,404,ciphertext=true)
                    val fresh = checkedJson(read.request("/v1/dev/read/challenge",challengeRequest,200),"challenge","proof","expires")
                    require(uuid(challenge,"challenge") != uuid(fresh,"challenge"))
                    val request = json("challenge" to uuid(fresh,"challenge").toString(),"proof" to proof(fresh),"start" to 0,"len" to cipher.size)
                    val downloaded = proxy.request("/v1/dev/read/$readTicket",request,200,cipher.size,ciphertext=true)
                    require(downloaded.contentEquals(cipher) && recipient.authenticateDownload(grant,downloaded))
                    val altered = downloaded.copyOf(); altered[altered.lastIndex] = (altered.last().toInt() xor 1).toByte()
                    require(!recipient.authenticateDownload(grant,altered))
                    proxy.request("/v1/dev/read/$readTicket",request,404,ciphertext=true)
                    val staleLease = checkedJson(read.request("/v1/dev/read/lease",leaseRequest,200),"lease","view_session","expires","renew_after","absolute_deadline")
                    val staleIssue = json("space" to space.toString(),"lease" to uuid(staleLease,"lease").toString(),"object" to objectId.toString(),"start" to 0,"len" to cipher.size,"prefetch" to false)
                    val staleTicket = uuid(checkedJson(read.request("/v1/dev/read/ticket",staleIssue,200),"ticket","expires","start","len"),"ticket")
                    val leaseOnly = checkedJson(read.request("/v1/dev/read/lease",leaseRequest,200),"lease","view_session","expires","renew_after","absolute_deadline")
                    require(uuid(leaseOnly,"lease") != uuid(staleLease,"lease"))
                    val deniedIssue = json("space" to space.toString(),"lease" to uuid(leaseOnly,"lease").toString(),"object" to objectId.toString(),"start" to 0,"len" to cipher.size,"prefetch" to false)
                    val staleChallengeRequest = json("ticket" to staleTicket.toString())
                    val staleChallenge = checkedJson(read.request("/v1/dev/read/challenge",staleChallengeRequest,200),"challenge","proof","expires")
                    val staleRead = json("challenge" to uuid(staleChallenge,"challenge").toString(),"proof" to proof(staleChallenge),"start" to 0,"len" to cipher.size)
                    require(env("DUETVAULT_PEER_DEVICE_REVOKE") in setOf("0", "1"))
                    val hard = env("DUETVAULT_PEER_DEVICE_REVOKE") == "1"
                    app.request(if (hard) "/v1/dev/upload/peer-revoke" else "/v1/dev/upload/peer-depart",ByteArray(0),204)
                    read.request("/v1/dev/read/lease",leaseRequest,404)
                    read.request("/v1/dev/read/ticket",deniedIssue,404)
                    if (hard) {
                        read.request("/v1/dev/read/challenge",staleChallengeRequest,404)
                        proxy.request("/v1/dev/read/$staleTicket",staleRead,404,ciphertext=true)
                    } else {
                        // H1 permits previously issued reads after membership departure.
                        val late = proxy.request("/v1/dev/read/$staleTicket",staleRead,200,cipher.size,ciphertext=true)
                        require(late.contentEquals(cipher) && recipient.authenticateDownload(grant,late))
                    }
                }
            }
        }
        println("Kotlin/JNA host independent recipient grant + exact ciphertext upload/read + revoked lease denial passed")
    } catch (_: Throwable) {
        // Do not log proof, IDs, response bodies, native objects or metadata.
        println("Kotlin/JNA host exchange fixture failed")
        kotlin.system.exitProcess(1)
    }
}
