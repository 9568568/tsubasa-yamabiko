// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.transport

import com.theslugger.tsubasa.stream.CCResume
import java.util.concurrent.ConcurrentHashMap

/**
 * What each server told us the way to us carries (314.67 `FieldLine`, PROTOCOL 5.14),
 * remembered per server + transport for a day, highest rate kept, and said back with
 * the first packets of a later session so the server begins at that speed.
 * The app layer may persist entries via [listener] and seed them back with [seed].
 */
object LineMemory {
    private data class Entry(val resume: CCResume, val atMs: Long)

    private val entries = ConcurrentHashMap<String, Entry>()

    @Volatile var listener: ((String, CCResume) -> Unit)? = null

    private const val DAY_MS = 24L * 60 * 60 * 1000

    fun key(server: String, underTcp: Boolean): String =
        server.lowercase() + if (underTcp) "|tcp" else "|udp"

    fun remember(server: String, underTcp: Boolean, r: CCResume) {
        if (r.bandwidth <= 0.0 || r.minRttNanos <= 0L) return
        val k = key(server, underTcp)
        val now = System.currentTimeMillis()
        val prev = entries[k]
        val keep = if (prev != null && now - prev.atMs < DAY_MS && prev.resume.bandwidth > r.bandwidth) {
            prev.resume
        } else r
        entries[k] = Entry(keep, now)
        listener?.invoke(k, keep)
    }

    fun recall(server: String, underTcp: Boolean): CCResume? {
        val e = entries[key(server, underTcp)] ?: return null
        if (System.currentTimeMillis() - e.atMs >= DAY_MS) {
            entries.remove(key(server, underTcp))
            return null
        }
        return e.resume
    }

    fun seed(k: String, r: CCResume, atMs: Long) {
        if (System.currentTimeMillis() - atMs < DAY_MS) entries[k] = Entry(r, atMs)
    }

    fun snapshot(): Map<String, Pair<CCResume, Long>> =
        entries.mapValues { it.value.resume to it.value.atMs }

    internal fun clearForTest() = entries.clear()
}
