package local.lazywolf.client

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketException
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.KeyStore
import java.security.MessageDigest
import java.util.Base64
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** Test-APK-only TLS console. No real service, account, key, or tunnel is involved. */
internal class ClaimTlsServer(
    context: Context,
    private val mode: Mode = Mode.SUCCESS,
    private val beforeReply: (() -> Unit)? = null,
    private val catalog: CatalogMode? = null
) : Closeable {
    enum class Mode { SUCCESS, GONE, OLD_SERVER, BAD_REPLY, POST_DISCONNECT }
    enum class CatalogMode { SUCCESS, EMPTY, REVOKED, GATEWAY }

    private val stopping = AtomicBoolean()
    private val failed = AtomicBoolean()
    private val active = AtomicReference<SSLSocket?>()
    private val gets = AtomicInteger()
    private val posts = AtomicInteger()
    private val catalogs = AtomicInteger()
    private val server: SSLServerSocket
    private val thread: Thread
    private val pin: String

    val getCount: Int get() = gets.get()
    val postCount: Int get() = posts.get()
    val protocolFailed: Boolean get() = failed.get()
    val catalogCount: Int get() = catalogs.get()

    init {
        val password = "lazywolf-test-only".toCharArray()
        val keys = KeyStore.getInstance("PKCS12")
        try {
            context.assets.open("claim-fixture.p12").use { keys.load(it, password) }
            val managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
            managers.init(keys, password)
            val tls = SSLContext.getInstance("TLS")
            tls.init(managers.keyManagers, null, null)
            pin = MessageDigest.getInstance("SHA-256")
                .digest(keys.getCertificate("fixture").publicKey.encoded)
                .joinToString("") { "%02x".format(it.toInt() and 0xff) }
            server = tls.serverSocketFactory.createServerSocket() as SSLServerSocket
            server.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 8)
        } finally {
            password.fill('\u0000')
        }
        thread = Thread({ serve() }, "lazywolf-test-tls").apply {
            isDaemon = true
            start()
        }
    }

    fun claimUri(wrongPin: Boolean = false): String {
        val link = "https://127.0.0.1:${server.localPort}/claim/$TOKEN"
        // Change one nibble while preserving a valid, nonzero SHA-256 value.
        val supplied = if (wrongPin) (if (pin[0] == 'a') "b" else "a") + pin.drop(1) else pin
        return "lazywolf://claim?v=1&u=" + URLEncoder.encode(link, "UTF-8") + "&spki=$supplied"
    }

    private fun serve() {
        while (!stopping.get()) {
            val socket = try {
                server.accept() as SSLSocket
            } catch (_: SocketException) {
                if (!stopping.get()) failed.set(true)
                break
            } catch (_: Exception) {
                failed.set(true)
                break
            }
            active.set(socket)
            try {
                socket.use {
                    it.soTimeout = 5000
                    it.startHandshake()
                    handle(it)
                }
            } catch (_: SSLException) {
                // A mismatched pin terminates TLS before any HTTP request.
            } catch (_: Exception) {
                if (!stopping.get()) failed.set(true)
            } finally {
                active.compareAndSet(socket, null)
            }
        }
    }

    private fun handle(socket: SSLSocket) {
        val input = BufferedInputStream(socket.inputStream)
        // Some TLS versions complete the server handshake before the client
        // rejects its SPKI. A clean close here still means zero HTTP requests.
        input.mark(1)
        val first = try { input.read() } catch (_: IOException) { return }
        if (first < 0) return
        input.reset()
        val request = readLine(input, 2048).split(' ')
        check(request.size == 3 && request[2] == "HTTP/1.1")
        // This fixture emulates a legacy server with a GET-only catalog.
        if (catalog != null && request[1] == "/api/device/services/stream") {
            while (readLine(input, 2048).isNotEmpty()) { }
            reply(socket, 404, "{}")
            return
        }
        check(request[1] == "/claim/$TOKEN" || (catalog != null && request[1] == "/api/device/services"))
        val headers = linkedMapOf<String, String>()
        var headerBytes = 0
        while (true) {
            val line = readLine(input, 2048)
            headerBytes += line.length + 2
            check(headerBytes <= 8192 && headers.size <= 32)
            if (line.isEmpty()) break
            val colon = line.indexOf(':')
            check(colon > 0)
            val name = line.substring(0, colon).lowercase(Locale.ROOT)
            check(!headers.containsKey(name))
            headers[name] = line.substring(colon + 1).trim()
        }
        check(!headers.containsKey("transfer-encoding"))
        val size = headers["content-length"]?.toInt() ?: 0
        check(size in 0..4096)
        if (request[1] == "/api/device/services") {
            check(request[0] == "GET" && size == 0)
            check(headers["x-lazywolf-device"] == CATALOG_DEVICE)
            check(headers["authorization"] == "Bearer ${expectedCatalogToken()}")
            catalogs.incrementAndGet()
            if (catalog == CatalogMode.REVOKED) {
                reply(socket, 401, """{"error":"device_unauthorized"}""",
                    "WWW-Authenticate: Bearer realm=\"lazywolf-device-catalog\"\r\n")
            } else if (catalog == CatalogMode.GATEWAY) reply(socket, 401, "{}")
            else reply(socket, 200, catalogReply())
            return
        }
        val body = ByteArray(size)
        try {
            var position = 0
            while (position < size) {
                val count = input.read(body, position, size - position)
                check(count > 0)
                position += count
            }
            when (request[0]) {
                "GET" -> {
                    check(size == 0)
                    gets.incrementAndGet()
                    when (mode) {
                        Mode.GONE -> reply(socket, 404, "{}")
                        Mode.OLD_SERVER -> reply(socket, 200, "{}")
                        else -> reply(socket, 200, "{}", "X-LazyWolf-Claim: client-key/1\r\n")
                    }
                }
                "POST" -> {
                    check(headers["content-type"] == "application/x-www-form-urlencoded")
                    val fields = linkedMapOf<String, String>()
                    body.toString(Charsets.US_ASCII).split('&').forEach { field ->
                        val pair = field.split('=', limit = 2)
                        check(pair.size == 2)
                        val name = URLDecoder.decode(pair[0], "UTF-8")
                        check(!fields.containsKey(name))
                        fields[name] = URLDecoder.decode(pair[1], "UTF-8")
                    }
                    check(fields.size == 2 && fields["confirm"] == "1")
                    val publicKey = fields["public_key"] ?: error("Missing public key")
                    check(Base64.getDecoder().decode(publicKey).size == 32)
                    posts.incrementAndGet()
                    beforeReply?.invoke()
                    when (mode) {
                        Mode.POST_DISCONNECT -> return
                        Mode.BAD_REPLY -> reply(socket, 200, "{}")
                        else -> reply(socket, 200, successReply(publicKey))
                    }
                }
                else -> error("Unexpected method")
            }
        } finally {
            body.fill(0)
        }
    }

    private fun readLine(input: BufferedInputStream, limit: Int): String {
        val bytes = ByteArrayOutputStream()
        while (bytes.size() <= limit) {
            val next = input.read()
            check(next >= 0)
            if (next == 10) {
                val line = bytes.toByteArray()
                check(line.isNotEmpty() && line.last() == 13.toByte())
                return String(line, 0, line.size - 1, Charsets.US_ASCII)
            }
            check(next in 13..126)
            bytes.write(next)
        }
        error("Request line is too long")
    }

    private fun reply(socket: SSLSocket, status: Int, text: String, extra: String = "") {
        val body = text.toByteArray(Charsets.UTF_8)
        try {
            val reason = if (status == 200) "OK" else "Not Found"
            val headers = "HTTP/1.1 $status $reason\r\nContent-Type: application/json\r\n" +
                "Content-Length: ${body.size}\r\nConnection: close\r\n$extra\r\n"
            socket.outputStream.apply {
                write(headers.toByteArray(Charsets.US_ASCII))
                write(body)
                flush()
            }
        } finally {
            body.fill(0)
        }
    }

    private fun successReply(publicKey: String): String = JSONObject()
        .put("format", "lazywolf-claim/1")
        .put("device", JSONObject().put("id", if (catalog == null) "dev_android_fixture" else CATALOG_DEVICE).put("name", "Test phone"))
        .put("public_key", publicKey)
        .put("address", "10.66.66.20/32")
        .put("dns", JSONArray().put("10.66.66.1"))
        .put("mtu", 1420)
        .put("server_public_key", Base64.getEncoder().encodeToString(ByteArray(32) { 0x45 }))
        .put("preshared_key", Base64.getEncoder().encodeToString(syntheticPsk()))
        .put("allowed_ips", JSONArray().put("10.66.66.0/24").put("10.66.67.0/24"))
        .put("endpoints", JSONArray().put("127.0.0.1:51820"))
        .put("persistent_keepalive", 25)
        .apply { if (catalog != null) put("catalog_version", 1) }
        .toString()

    private fun catalogReply(): String {
        val rows = JSONArray()
        if (catalog != CatalogMode.EMPTY) {
            rows.put(JSONObject().put("id", "svc_0123456789abcdef").put("name", "家中电脑")
                .put("virtual_ip", "10.66.67.2").put("port", 3389).put("proto", "tcp"))
            rows.put(JSONObject().put("id", "svc_fedcba9876543210").put("name", "文件服务器")
                .put("virtual_ip", "10.66.67.3").put("port", 22).put("proto", "tcp"))
        }
        return JSONObject().put("format", "lazywolf-services/1").put("services", rows).toString()
    }

    /** Independent RFC 5869 extract/expand, never calls the production binding. */
    private fun expectedCatalogToken(): String {
        val psk = syntheticPsk()
        val mac = Mac.getInstance("HmacSHA256")
        val salt = ByteArray(32) { 0x45 }
        mac.init(SecretKeySpec(salt, "HmacSHA256"))
        val prk = mac.doFinal(psk)
        val info = ("lazywolf/device-catalog/v1\u0000" + CATALOG_DEVICE).toByteArray(Charsets.UTF_8)
        var derived: ByteArray? = null
        try {
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            mac.update(info)
            derived = mac.doFinal(byteArrayOf(1))
            return Base64.getUrlEncoder().withoutPadding().encodeToString(derived)
        } finally { psk.fill(0); salt.fill(0); prk.fill(0); info.fill(0); derived?.fill(0) }
    }

    override fun close() {
        stopping.set(true)
        active.getAndSet(null)?.let { runCatching { it.close() } }
        server.close()
        thread.join(2000)
        check(!thread.isAlive) { "Test TLS fixture did not stop" }
    }

    companion object {
        private val TOKEN = "A".repeat(43)
        private const val CATALOG_DEVICE = "dev_0123456789abcdef"
        fun syntheticPsk(): ByteArray = ByteArray(32) { 0x5a }
    }
}
