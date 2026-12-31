// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.transport

import java.io.File
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Per-server `CapTwoKeys` (`1 << 16`) capability cache matching Go `relay/hellos.go` + `yamabiko/hellos.go` (v313.05):
 * - When a node's URI carries `hello=browser` OR the server has previously announced `CapTwoKeys`,
 *   look handshakes send two independent X25519 keys (`oneKey = false`, matching Chrome 159).
 * - Otherwise sends legacy `oneKey = true` once; if the server answers with `CapTwoKeys`, records it permanently.
 * - If a server stops answering for [HELLOS_UNANSWERED] (20) consecutive hellos, forgets `knowsTwoKeys`
 *   so an upgraded/downgraded server automatically recovers.
 */
object HelloCache {
    const val HELLOS_UNANSWERED = 20
    private const val MAX_ENTRIES = 256

    private data class Entry(
        var knowsTwoKeys: Boolean = false,
        var unanswered: Int = 0
    )

    private val lock = ReentrantLock()
    private val entries = LinkedHashMap<String, Entry>()
    @Volatile private var backingFile: File? = null

    fun setBackingFile(file: File?) {
        lock.withLock {
            backingFile = file
            if (file != null && file.isFile) {
                loadLocked(file)
            }
        }
    }

    fun shouldUseOneKey(server: String, helloParam: String = ""): Boolean {
        if (helloParam.trim().equals("browser", ignoreCase = true)) {
            return false
        }
        val key = server.trim().lowercase()
        if (key.isEmpty()) return true
        return lock.withLock {
            val e = entries[key]
            !(e != null && e.knowsTwoKeys)
        }
    }

    fun recordSuccess(server: String, peerHasTwoKeys: Boolean) {
        val key = server.trim().lowercase()
        if (key.isEmpty()) return
        lock.withLock {
            val e = entries.getOrPut(key) { Entry() }
            e.unanswered = 0
            val changed = e.knowsTwoKeys != peerHasTwoKeys
            e.knowsTwoKeys = peerHasTwoKeys
            trimLocked()
            if (changed) saveLocked()
        }
    }

    fun recordUnanswered(server: String) {
        val key = server.trim().lowercase()
        if (key.isEmpty()) return
        lock.withLock {
            val e = entries[key] ?: return
            e.unanswered += 1
            if (e.knowsTwoKeys && e.unanswered >= HELLOS_UNANSWERED) {
                e.knowsTwoKeys = false
                e.unanswered = 0
                saveLocked()
            }
        }
    }

    fun knowsTwoKeys(server: String): Boolean {
        val key = server.trim().lowercase()
        if (key.isEmpty()) return false
        return lock.withLock { entries[key]?.knowsTwoKeys == true }
    }

    fun clear() {
        lock.withLock {
            entries.clear()
            saveLocked()
        }
    }

    private fun trimLocked() {
        while (entries.size > MAX_ENTRIES) {
            val first = entries.keys.firstOrNull() ?: break
            entries.remove(first)
        }
    }

    private fun loadLocked(file: File) {
        try {
            for (line in file.readLines(Charsets.UTF_8)) {
                val trimmed = line.trim()
                if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
                val parts = trimmed.split('\t')
                if (parts.size >= 2) {
                    val host = parts[0].trim().lowercase()
                    val knows = parts[1].trim() == "1"
                    val unans = parts.getOrNull(2)?.trim()?.toIntOrNull() ?: 0
                    if (host.isNotEmpty()) {
                        entries[host] = Entry(knowsTwoKeys = knows, unanswered = unans)
                    }
                }
            }
            trimLocked()
        } catch (_: Exception) {}
    }

    private fun saveLocked() {
        val f = backingFile ?: return
        try {
            f.parentFile?.mkdirs()
            val sb = StringBuilder()
            for ((k, v) in entries) {
                sb.append(k).append('\t').append(if (v.knowsTwoKeys) '1' else '0').append('\t').append(v.unanswered).append('\n')
            }
            f.writeText(sb.toString(), Charsets.UTF_8)
        } catch (_: Exception) {}
    }
}
