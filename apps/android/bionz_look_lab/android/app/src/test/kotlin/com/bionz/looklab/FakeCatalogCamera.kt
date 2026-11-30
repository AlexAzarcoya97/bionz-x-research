package com.bionz.looklab

import java.io.BufferedInputStream
import java.io.Closeable
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.Collections
import java.util.zip.CRC32
import org.json.JSONArray
import org.json.JSONObject

/**
 * A WiFiSync camera with a catalog, on a loopback port, for the real
 * CameraHttpClient: GET /status ("catalog":1), /catalog?after=&limit=,
 * /cpreview/<folder>/<name>, /cfile/<folder>/<name> (Range, X-File-Size,
 * X-CRC32, X-File-Name, X-File-Folder). One connection at a time, like the
 * camera. Every request line is kept in [requests].
 */
class FakeCatalogCamera(
    /** "folder/name" -> the file's bytes, in card order. */
    val files: LinkedHashMap<String, ByteArray>,
    private val pageLimit: Int = 3,
    private val catalog: Boolean = true
) : Closeable {
    private val server = ServerSocket(0, 8, InetAddress.getLoopbackAddress())
    val port: Int get() = server.localPort
    val requests: MutableList<String> = Collections.synchronizedList(ArrayList())

    /** Files whose embedded preview exists (others answer 404). */
    val previews = HashMap<String, ByteArray>()

    /** Protected files ("protected": true). */
    val protectedKeys = HashSet<String>()

    /** The next /cfile of these keys closes the connection after this many body bytes (a lost link). */
    val dropAfter = HashMap<String, Int>()

    /** /cfile of these keys answers this HTTP code. */
    val refuse = HashMap<String, Int>()

    @Volatile
    var queueHead = 0

    private val thread = Thread({ serve() }, "FakeCatalogCamera").apply {
        isDaemon = true
        start()
    }

    private fun serve() {
        while (!server.isClosed) {
            val sock = try {
                server.accept()
            } catch (_: Exception) {
                return
            }
            try {
                sock.use { handle(it) }
            } catch (_: Exception) {
                // The client went away: next connection.
            }
        }
    }

    private fun handle(sock: Socket) {
        val input = BufferedInputStream(sock.getInputStream())
        val head = StringBuilder()
        while (!head.endsWith("\r\n\r\n")) {
            val b = input.read()
            if (b < 0) return
            head.append(b.toChar())
        }
        val lines = head.split("\r\n")
        val (method, target) = lines[0].split(" ").let { it[0] to it[1] }
        requests.add("$method $target")
        val range = lines.firstOrNull { it.lowercase().startsWith("range:") }
            ?.substringAfter("bytes=")?.substringBefore('-')?.trim()?.toLongOrNull()
        val out = sock.getOutputStream()
        val path = target.substringBefore('?')
        val query = target.substringAfter('?', "").split('&').filter { it.contains('=') }
            .associate { it.substringBefore('=') to it.substringAfter('=') }
        when {
            path == "/status" -> json(out, status())
            path == "/catalog" && catalog -> json(out, page(query["after"], query["limit"]?.toIntOrNull() ?: 100))
            path.startsWith("/cpreview/") && catalog -> {
                val key = path.removePrefix("/cpreview/")
                val jpeg = previews[key]
                if (jpeg == null) error(out, 404, "no_preview") else bytes(out, 200, jpeg, emptyMap())
            }
            path.startsWith("/cfile/") && catalog -> cfile(out, path.removePrefix("/cfile/"), range)
            else -> error(out, 404, "no_route")
        }
        out.flush()
    }

    private fun status() = JSONObject().apply {
        put("camera_id", "a6400test")
        put("queue_head", queueHead)
        put("queue_len", 0)
        put("ack", queueHead)
        put("power_state", 2)
        put("ack_mode", "per_file")
        if (catalog) put("catalog", 1)
    }

    private fun page(after: String?, limit: Int): JSONObject {
        val keys = files.keys.toList()
        val start = if (after == null) 0 else keys.indexOf(after) + 1
        val slice = keys.drop(start).take(minOf(limit, pageLimit))
        val arr = JSONArray()
        for (k in slice) {
            arr.put(
                JSONObject().apply {
                    put("folder", k.substringBefore('/'))
                    put("name", k.substringAfter('/'))
                    put("ext", k.substringAfterLast('.'))
                    put("size", files.getValue(k).size)
                    put("date", 1_700_000_000L + keys.indexOf(k))
                    put("protected", k in protectedKeys)
                }
            )
        }
        val more = start + slice.size < keys.size
        return JSONObject().apply {
            put("files", arr)
            put("next", if (more) slice.last() else JSONObject.NULL)
        }
    }

    private fun cfile(out: OutputStream, key: String, range: Long?) {
        if (key.contains("..")) return error(out, 400, "bad_path")
        refuse[key]?.let { return error(out, it, "refused") }
        val data = files[key] ?: return error(out, 404, "not_found")
        val from = range ?: 0L
        val body = data.copyOfRange(from.toInt(), data.size)
        val crc = CRC32().apply { update(data) }.value
        val headers = mapOf(
            "X-File-Size" to data.size.toString(),
            "X-CRC32" to "%08x".format(crc),
            "X-File-Name" to key.substringAfter('/'),
            "X-File-Folder" to key.substringBefore('/')
        )
        val drop = dropAfter.remove(key)
        if (drop != null) {
            // Announce the whole body, send part of it, and close: a lost link.
            writeHead(out, if (range != null) 206 else 200, body.size.toLong(), headers)
            out.write(body, 0, minOf(drop, body.size))
            return
        }
        bytes(out, if (range != null) 206 else 200, body, headers)
    }

    private fun json(out: OutputStream, j: JSONObject) =
        bytes(out, 200, j.toString().toByteArray(StandardCharsets.UTF_8), mapOf("Content-Type" to "application/json"))

    private fun error(out: OutputStream, code: Int, err: String) =
        bytes(out, code, "{\"error\":\"$err\"}".toByteArray(StandardCharsets.UTF_8), emptyMap())

    private fun bytes(out: OutputStream, code: Int, body: ByteArray, headers: Map<String, String>) {
        writeHead(out, code, body.size.toLong(), headers)
        out.write(body)
    }

    private fun writeHead(out: OutputStream, code: Int, length: Long, headers: Map<String, String>) {
        val sb = StringBuilder("HTTP/1.1 $code X\r\n")
        for ((k, v) in headers) sb.append(k).append(": ").append(v).append("\r\n")
        sb.append("Content-Length: ").append(length).append("\r\nConnection: close\r\n\r\n")
        out.write(sb.toString().toByteArray(StandardCharsets.US_ASCII))
    }

    fun client() = CameraHttpClient("127.0.0.1", port, requireBoundNetwork = false) { null }

    override fun close() {
        server.close()
        thread.join(1_000)
    }
}
