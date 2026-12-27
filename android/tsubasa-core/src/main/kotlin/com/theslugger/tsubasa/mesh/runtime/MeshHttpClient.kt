// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.mesh.runtime

import com.theslugger.tsubasa.stream.TsubasaStream
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.ByteArrayOutputStream

@Serializable
data class MeshThing(
    val port: Int = 0,
    val program: String = "",
    val speaks: String = "",
    val title: String = ""
)

@Serializable
data class RemoteAbout(
    val program: String = "",
    val version: String = "",
    val system: String = "",
    val began: String = "",
    @SerialName("on_trial") val onTrial: Boolean = false,
    val out: String = "",
    @SerialName("out_is_there") val outIsThere: Boolean = false
)

@Serializable
data class RemoteUpdateInfo(
    val release: String = "",
    val newer: Boolean = false,
    @SerialName("trial_ms") val trialMs: Long = 60_000L
)

@Serializable
data class RemoteTrialResult(
    val ok: Boolean,
    val release: String = "",
    val straight: Boolean = false,
    val message: String = ""
)

data class MeshHttpResponse(
    val statusCode: Int,
    val statusLine: String,
    val headers: Map<String, String>,
    val body: ByteArray
) {
    val bodyText: String get() = String(body, Charsets.UTF_8)
    val isSuccess: Boolean get() = statusCode in 200..299
}

/**
 * Pure-Kotlin HTTP/1.1 client over `tsubasa:` mesh streams (`relay/asked.go`, `internal/yamabiko/afar.go`).
 *
 * Supports:
 * - `/v1/about`, `/v1/users`, `/v1/flows`, `/v1/logs`, `/v1/settings`, `/v1/update`, `/v1/settings/keep`, `/v1/restart`
 * - `/at/{name}/{path...}` path resolution helper
 * - Remote service discovery over `:` stream (`Things`)
 * - `tryAfar` 60-second trial rollback orchestrator (for remote VPS `tsubasa-tun` settings & updates;
 *   Android sandbox NEVER self-updates its own APK binary).
 */
class MeshHttpClient(
    private val openKeeperStream: (peerNameOrId: String) -> TsubasaStream,
    private val openThingsStream: ((peerNameOrId: String) -> TsubasaStream)? = null,
    private val isDirectPeer: ((peerNameOrId: String) -> Boolean)? = null
) {
    companion object {
        const val DEFAULT_TRIAL_MS = 60_000L
        const val POLL_INTERVAL_MS = 300L
        private const val MAX_RESPONSE_BYTES = 4 * 1024 * 1024

        val json = Json {
            ignoreUnknownKeys = true
            isLenient = true
            encodeDefaults = true
        }

        /** Formats an HTTP/1.1 request wire buffer for a `tsubasa:` stream (`Host: localhost`). */
        fun buildRequestBytes(
            method: String,
            path: String,
            body: ByteArray? = null,
            contentType: String = "application/json"
        ): ByteArray {
            val cleanPath = if (path.startsWith("/")) path else "/$path"
            val sb = StringBuilder(160)
            sb.append(method.uppercase()).append(' ').append(cleanPath).append(" HTTP/1.1\r\n")
            sb.append("Host: localhost\r\n")
            sb.append("User-Agent: Yamabiko-Android/3.13.5\r\n")
            sb.append("Connection: close\r\n")
            if (body != null && body.isNotEmpty()) {
                sb.append("Content-Type: ").append(contentType).append("\r\n")
                sb.append("Content-Length: ").append(body.size).append("\r\n")
            } else if (method.equals("POST", ignoreCase = true) || method.equals("PUT", ignoreCase = true)) {
                sb.append("Content-Length: 0\r\n")
            }
            sb.append("\r\n")
            val head = sb.toString().toByteArray(Charsets.US_ASCII)
            if (body == null || body.isEmpty()) return head
            val full = ByteArray(head.size + body.size)
            System.arraycopy(head, 0, full, 0, head.size)
            System.arraycopy(body, 0, full, head.size, body.size)
            return full
        }

        /** Parses an HTTP/1.1 wire response (supports `Content-Length`, `Transfer-Encoding: chunked`, or EOF-delimited). */
        fun parseResponseBytes(raw: ByteArray): MeshHttpResponse {
            val sepIdx = findHeaderEnd(raw)
            if (sepIdx < 0) {
                throw IllegalArgumentException("http: incomplete response headers")
            }
            val headerText = String(raw, 0, sepIdx, Charsets.ISO_8859_1)
            val lines = headerText.split("\r\n")
            val statusLine = lines.firstOrNull()?.trim().orEmpty()
            val parts = statusLine.split(' ', limit = 3)
            val statusCode = parts.getOrNull(1)?.toIntOrNull()
                ?: throw IllegalArgumentException("http: malformed status line: $statusLine")
            val headers = LinkedHashMap<String, String>()
            for (i in 1 until lines.size) {
                val line = lines[i]
                val colon = line.indexOf(':')
                if (colon > 0) {
                    val k = line.substring(0, colon).trim().lowercase()
                    val v = line.substring(colon + 1).trim()
                    headers[k] = v
                }
            }
            val bodyStart = sepIdx + 4
            val rawBody = if (bodyStart < raw.size) raw.copyOfRange(bodyStart, raw.size) else ByteArray(0)
            val isChunked = headers["transfer-encoding"]?.lowercase()?.contains("chunked") == true
            val contentLen = headers["content-length"]?.toIntOrNull()
            val decodedBody = when {
                isChunked -> decodeChunked(rawBody)
                contentLen != null && contentLen >= 0 -> rawBody.copyOf(minOf(contentLen, rawBody.size))
                else -> rawBody
            }
            return MeshHttpResponse(statusCode, statusLine, headers, decodedBody)
        }

        private fun findHeaderEnd(b: ByteArray): Int {
            for (i in 0..b.size - 4) {
                if (b[i] == '\r'.code.toByte() &&
                    b[i + 1] == '\n'.code.toByte() &&
                    b[i + 2] == '\r'.code.toByte() &&
                    b[i + 3] == '\n'.code.toByte()
                ) return i
            }
            return -1
        }

        private fun decodeChunked(raw: ByteArray): ByteArray {
            val out = ByteArrayOutputStream(raw.size)
            var pos = 0
            while (pos < raw.size) {
                var crlf = -1
                for (i in pos until raw.size - 1) {
                    if (raw[i] == '\r'.code.toByte() && raw[i + 1] == '\n'.code.toByte()) {
                        crlf = i
                        break
                    }
                }
                if (crlf < 0) break
                val sizeStr = String(raw, pos, crlf - pos, Charsets.US_ASCII).substringBefore(';').trim()
                val chunkLen = sizeStr.toIntOrNull(16) ?: break
                pos = crlf + 2
                if (chunkLen == 0) break
                val take = minOf(chunkLen, raw.size - pos)
                if (take > 0) out.write(raw, pos, take)
                pos += take + 2 // skip trailing \r\n
            }
            return out.toByteArray()
        }
    }

    /** Executes an HTTP/1.1 request over a `tsubasa:` stream to [peer]. */
    fun request(
        peer: String,
        method: String,
        path: String,
        body: ByteArray? = null,
        contentType: String = "application/json",
        timeoutSeconds: Double = 15.0
    ): MeshHttpResponse {
        val stream = openKeeperStream(peer)
        try {
            val req = buildRequestBytes(method, path, body, contentType)
            stream.write(req)
            stream.closeWrite()

            val out = ByteArrayOutputStream(4096)
            val deadlineMs = System.currentTimeMillis() + (timeoutSeconds * 1000.0).toLong()
            while (out.size() < MAX_RESPONSE_BYTES) {
                val remSec = (deadlineMs - System.currentTimeMillis()) / 1000.0
                if (remSec <= 0.0) break
                val chunk = try {
                    stream.read(32768, timeoutSeconds = remSec)
                } catch (_: Exception) {
                    break
                }
                if (chunk.isEmpty()) break
                out.write(chunk)
            }
            return parseResponseBytes(out.toByteArray())
        } finally {
            stream.close()
        }
    }

    /**
     * Parses a `/at/{name}/{subpath...}` remote management route and executes it over `tsubasa:`.
     * Handles `/at/{name}/set` and `/at/{name}/update` via the 60s trial orchestrator (`tryAfar`).
     */
    fun requestAt(
        atPath: String,
        method: String = "GET",
        body: ByteArray? = null
    ): MeshHttpResponse {
        val trimmed = atPath.trim()
        require(trimmed.startsWith("/at/")) { "http: expected /at/<name>/<path>" }
        val rest = trimmed.removePrefix("/at/")
        val slash = rest.indexOf('/')
        val peer = if (slash > 0) rest.substring(0, slash) else rest
        val sub = if (slash > 0) rest.substring(slash) else "/"
        if (method.equals("POST", ignoreCase = true) && sub == "/set") {
            val res = applySettingsWithTrial(peer, body?.toString(Charsets.UTF_8) ?: "{}")
            val jsonBody = """{"release":"${res.release}","straight":${res.straight},"ok":${res.ok},"message":"${res.message.replace("\"", "'")}"}"""
            return MeshHttpResponse(if (res.ok) 200 else 502, "HTTP/1.1 ${if (res.ok) "200 OK" else "502 Bad Gateway"}", emptyMap(), jsonBody.toByteArray())
        }
        if (method.equals("POST", ignoreCase = true) && sub == "/update") {
            val res = triggerRemoteUpdateWithTrial(peer)
            val jsonBody = """{"release":"${res.release}","straight":${res.straight},"ok":${res.ok},"message":"${res.message.replace("\"", "'")}"}"""
            return MeshHttpResponse(if (res.ok) 200 else 502, "HTTP/1.1 ${if (res.ok) "200 OK" else "502 Bad Gateway"}", emptyMap(), jsonBody.toByteArray())
        }
        return request(peer, method, sub, body)
    }

    fun getAbout(peer: String): RemoteAbout {
        val resp = request(peer, "GET", "/v1/about", timeoutSeconds = 8.0)
        if (!resp.isSuccess) throw IllegalStateException("HTTP ${resp.statusCode}: ${resp.bodyText}")
        return json.decodeFromString(RemoteAbout.serializer(), resp.bodyText)
    }

    fun getSettings(peer: String): String {
        val resp = request(peer, "GET", "/v1/settings", timeoutSeconds = 10.0)
        if (!resp.isSuccess) throw IllegalStateException("HTTP ${resp.statusCode}: ${resp.bodyText}")
        return resp.bodyText
    }

    fun getUsers(peer: String): String {
        val resp = request(peer, "GET", "/v1/users", timeoutSeconds = 10.0)
        if (!resp.isSuccess) throw IllegalStateException("HTTP ${resp.statusCode}: ${resp.bodyText}")
        return resp.bodyText
    }

    fun getFlows(peer: String): String {
        val resp = request(peer, "GET", "/v1/flows", timeoutSeconds = 10.0)
        if (!resp.isSuccess) throw IllegalStateException("HTTP ${resp.statusCode}: ${resp.bodyText}")
        return resp.bodyText
    }

    fun getLogs(peer: String, after: Long = 0L): String {
        val path = if (after > 0L) "/v1/logs?after=$after" else "/v1/logs"
        val resp = request(peer, "GET", path, timeoutSeconds = 10.0)
        if (!resp.isSuccess) throw IllegalStateException("HTTP ${resp.statusCode}: ${resp.bodyText}")
        return resp.bodyText
    }

    fun checkRemoteUpdate(peer: String): RemoteUpdateInfo {
        val resp = request(peer, "GET", "/v1/update", timeoutSeconds = 15.0)
        if (!resp.isSuccess) throw IllegalStateException("HTTP ${resp.statusCode}: ${resp.bodyText}")
        return json.decodeFromString(RemoteUpdateInfo.serializer(), resp.bodyText)
    }

    /** Discovers services exposed on [peer] over a `:` stream (requires `Open`/grant, not `Manage`). */
    fun getThings(peer: String): List<MeshThing> {
        val opener = openThingsStream ?: return emptyList()
        val stream = opener(peer)
        try {
            stream.closeWrite()
            val out = ByteArrayOutputStream(1024)
            while (out.size() < 1024 * 1024) {
                val chunk = try { stream.read(16384, timeoutSeconds = 8.0) } catch (_: Exception) { break }
                if (chunk.isEmpty()) break
                out.write(chunk)
            }
            val text = out.toString(Charsets.UTF_8.name()).trim()
            if (text.isEmpty() || text == "null") return emptyList()
            return json.decodeFromString(text)
        } finally {
            stream.close()
        }
    }

    /**
     * `tryAfar` 60-second trial rollback orchestrator for `POST /v1/settings` (`afar.go:tryAfar`).
     */
    fun applySettingsWithTrial(
        peer: String,
        settingsJson: String,
        onProgress: ((String) -> Unit)? = null
    ): RemoteTrialResult = runWithTrial(
        peer = peer,
        triggerPath = "/v1/settings",
        triggerBody = settingsJson.toByteArray(Charsets.UTF_8),
        triggerTimeoutSec = 20.0,
        onProgress = onProgress
    )

    /**
     * Triggers remote VPS `tsubasa-tun` update via `POST /v1/update` with 60s trial confirmation
     * (`POST /v1/settings/keep`). Never touches local Android APK binaries.
     */
    fun triggerRemoteUpdateWithTrial(
        peer: String,
        onProgress: ((String) -> Unit)? = null
    ): RemoteTrialResult = runWithTrial(
        peer = peer,
        triggerPath = "/v1/update",
        triggerBody = ByteArray(0),
        triggerTimeoutSec = 180.0, // remote download & verify can take > 15s
        onProgress = onProgress
    )

    private fun runWithTrial(
        peer: String,
        triggerPath: String,
        triggerBody: ByteArray,
        triggerTimeoutSec: Double,
        onProgress: ((String) -> Unit)?
    ): RemoteTrialResult {
        val before = try {
            getAbout(peer)
        } catch (e: Exception) {
            return RemoteTrialResult(false, message = "无法读取远端节点状态: ${e.message}")
        }

        onProgress?.invoke("正在向 $peer 发送变更请求…")
        val triggerResp = try {
            request(peer, "POST", triggerPath, triggerBody, timeoutSeconds = triggerTimeoutSec)
        } catch (e: Exception) {
            return RemoteTrialResult(false, message = "请求失败: ${e.message}")
        }
        if (!triggerResp.isSuccess) {
            return RemoteTrialResult(false, message = "远端拒绝 (HTTP ${triggerResp.statusCode}): ${triggerResp.bodyText}")
        }

        val info = try {
            json.decodeFromString(RemoteUpdateInfo.serializer(), triggerResp.bodyText)
        } catch (_: Exception) {
            RemoteUpdateInfo(trialMs = DEFAULT_TRIAL_MS)
        }
        val trialMs = if (info.trialMs in 1_000L..300_000L) info.trialMs else DEFAULT_TRIAL_MS
        val deadline = System.currentTimeMillis() + trialMs
        onProgress?.invoke("等待远端重启并在 ${trialMs / 1000}s 试用期内确认连通性…")

        var confirmed = false
        while (System.currentTimeMillis() < deadline) {
            try {
                Thread.sleep(POLL_INTERVAL_MS)
            } catch (_: InterruptedException) {
                break
            }
            val nowAbout = try { getAbout(peer) } catch (_: Exception) { continue }
            if (nowAbout.began.isNotEmpty() && nowAbout.began != before.began && nowAbout.onTrial) {
                val keepResp = try {
                    request(peer, "POST", "/v1/settings/keep", ByteArray(0), timeoutSeconds = 8.0)
                } catch (_: Exception) {
                    null
                }
                if (keepResp != null && keepResp.isSuccess) {
                    confirmed = true
                    break
                }
            }
        }
        if (!confirmed) {
            return RemoteTrialResult(
                ok = false,
                release = info.release,
                message = "未能在试用期内确认新配置，远端将自动回滚到先前状态"
            )
        }
        val straight = isDirectPeer?.invoke(peer) ?: true
        return RemoteTrialResult(
            ok = true,
            release = info.release,
            straight = straight,
            message = if (info.release.isNotEmpty()) "远端已升级至 ${info.release} 并提交确认" else "配置已应用并提交确认"
        )
    }
}
