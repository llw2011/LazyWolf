package local.lazywolf.client

import android.content.Context
import android.content.pm.PackageManager
import android.os.Process
import android.os.SystemClock
import android.util.AtomicFile
import local.lazywolf.client.filter.PrivacySafety
import local.lazywolf.client.vpn.filter.FlowObservation
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest

/** Only loaded by the debug acceptance service and only for an explicitly selected app. */
internal class BackgroundObservation private constructor(
    val name: String, private val uid: Int, private val runId: String, private val version: Long,
    val stopOnFirstDenial: Boolean, private val firstDenied: (() -> Unit)?
) : FlowObservation {
    private class Row(val protocol: Int, val ip: Int, val port: Int, val kind: String, val first: Long) {
        var last = first
        var up = 0L
        var down = 0L
        var denials = 0L
        var sni: String? = null
        var httpHost: String? = null
    }
    private val started = SystemClock.elapsedRealtime()
    private val rows = mutableListOf<Row>()
    private var dropped = 0L
    private var earlyStopRequested = false

    private fun elapsed() = SystemClock.elapsedRealtime() - started
    private fun row(protocol: Int, ip: Int, port: Int, kind: String, aggregate: Boolean): Row? {
        if (aggregate) rows.firstOrNull { it.ip == ip && it.port == port && it.protocol == protocol && it.kind == kind }?.let { return it }
        if (rows.size >= 96) { dropped++; return null }
        return Row(protocol, ip, port, kind, elapsed()).also { rows.add(it) }
    }
    @Synchronized override fun denied(uid: Int, protocol: Int, address: Int, port: Int) {
        if (uid != this.uid) return
        row(protocol, address, port, "policy_denied", true)?.let { it.denials++; it.last = elapsed() }
        if (stopOnFirstDenial && !earlyStopRequested && firstDenied != null) {
            earlyStopRequested = true
            firstDenied.invoke()
        }
    }
    @Synchronized override fun datagram(uid: Int, address: Int, port: Int, bytes: Int, received: Boolean) {
        if (uid != this.uid) return
        row(17, address, port, "udp_relay", true)?.let {
            if (received) it.down += bytes else it.up += bytes
            it.last = elapsed()
        }
    }
    @Synchronized override fun connected(uid: Int, address: Int, port: Int): FlowObservation.Stream? {
        if (uid != this.uid) return null
        // Each connected TCP stream has its own counters and SNI, even when several hosts share an IP.
        val line = row(6, address, port, "tcp_connected", false) ?: return null
        return object : FlowObservation.Stream {
            private val hello = ObservedClientHello()
            private val http = ObservedHttpHost(port)
            override fun uploaded(buffer: ByteArray, count: Int) {
                // Only the upload thread uses this parser. Nothing from the buffer is persisted.
                val host = hello.accept(buffer, count)
                val authority = http.accept(buffer, count)
                synchronized(this@BackgroundObservation) {
                    line.up += count
                    line.last = elapsed()
                    if (host != null) line.sni = host
                    if (authority != null) line.httpHost = authority
                }
            }
            override fun downloaded(count: Int) {
                synchronized(this@BackgroundObservation) { line.down += count; line.last = elapsed() }
            }
        }
    }
    @Synchronized fun save(context: Context, phase: String, reason: String) {
        val list = JSONArray()
        for (r in rows) {
            val ip = (3 downTo 0).joinToString(".") { ((r.ip ushr (it * 8)) and 255).toString() }
            list.put(JSONObject().put("ip", ip).put("port", r.port).put("transport", if (r.protocol == 6) "tcp" else "udp")
                .put("event", r.kind).put("up_bytes", r.up).put("down_bytes", r.down).put("denials", r.denials)
                .put("first_ms", r.first).put("last_ms", r.last)
                .put("tls_outer_sni", r.sni ?: JSONObject.NULL).put("http_host", r.httpHost ?: JSONObject.NULL)
                .put("domain", r.sni ?: r.httpHost ?: JSONObject.NULL).put("domain_source", when {
                    r.sni != null -> "tls_client_hello_outer_sni"
                    r.httpHost != null -> "http1_host_header"
                    else -> JSONObject.NULL
                }))
        }
        val report = JSONObject().put("run_id", runId).put("package", name).put("uid", uid)
            .put("version_code", version).put("phase", phase).put("reason", reason)
            .put("stop_on_first_denial", stopOnFirstDenial).put("early_stop_requested", earlyStopRequested)
            .put("elapsed_ms", elapsed()).put("unrecorded_events", dropped).put("flows", list)
        val atomic = AtomicFile(File(context.filesDir, REPORT))
        val stream = atomic.startWrite()
        try { stream.write(report.toString().toByteArray(Charsets.UTF_8)); atomic.finishWrite(stream) }
        catch (error: Exception) { atomic.failWrite(stream); throw error }
    }
    companion object {
        const val CONFIG = "privacy-observation-target.json"
        const val REPORT = "privacy-observation-report.json"
        val phases = setOf("observe_allow", "observe_deny", "observe_restore")
        fun load(context: Context, firstDenied: (() -> Unit)? = null): BackgroundObservation {
            val file = File(context.filesDir, CONFIG)
            require(file.length() in 1..2048)
            val json = JSONObject(file.readText(Charsets.UTF_8))
            val name = json.getString("package")
            require(name.length <= 255 && Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+").matches(name))
            require(name != context.packageName && name != "local.lazywolf.client")
            val run = json.getString("run_id")
            require(Regex("[a-f0-9]{32}").matches(run))
            val manager = context.packageManager
            val info = manager.getPackageInfo(name, PackageManager.GET_SIGNING_CERTIFICATES or PackageManager.GET_PERMISSIONS)
            val uid = requireNotNull(info.applicationInfo).uid
            require(uid == json.getInt("uid") && info.longVersionCode == json.getLong("version_code"))
            require(info.requestedPermissions?.contains(android.Manifest.permission.INTERNET) == true)
            val members = manager.getPackagesForUid(uid)?.toSet()
            require(members == setOf(name) && !PrivacySafety.protectedGroup(uid, Process.myUid(), members, true))
            val signer = requireNotNull(info.signingInfo?.apkContentsSigners?.singleOrNull())
            val digest = MessageDigest.getInstance("SHA-256").digest(signer.toByteArray()).joinToString("") { "%02x".format(it) }
            require(digest.equals(json.getString("signer_sha256"), ignoreCase = true))
            val stopEarly = if (json.has("stop_on_first_denial")) {
                requireNotNull(json.get("stop_on_first_denial") as? Boolean)
            } else false
            return BackgroundObservation(name, uid, run, info.longVersionCode, stopEarly, firstDenied)
        }
    }
}
