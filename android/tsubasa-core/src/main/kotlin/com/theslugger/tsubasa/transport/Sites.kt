// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.transport

import java.net.Inet6Address
import java.net.InetAddress
import java.util.concurrent.locks.ReentrantLock
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.concurrent.withLock

/**
 * 29-Site Akamai HTTP/3 SNI pool & blocked-SNI rotation state machine matching upstream
 * `tsubasa/relay/sites.go` and `tsubasa/relay/dialports.go` (`v313.70`, `CapElsewhere` bit 22).
 *
 * - Deterministically orders the 29 Akamai HTTP/3 cover sites per `(psk, server)` via
 *   `HMAC-SHA256(key=psk, msg="site " + server + " " + name)` sorted by unsigned byte order.
 * - Supports `-look quic` / `-look tls` with empty `lookName` (automatic selection) and distinct
 *   per-path cover sites when the server announced `CAP_ELSEWHERE`.
 * - Tracks 24-hour cut-off SNIs, unanswered hello threshold ([SITE_TRIES] = 3), doubted site
 *   during spare-port probing, and learned server spare ports.
 */
class Sites(
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) {
    companion object {
        /** Exact upstream v313.70 29-site Akamai HTTP/3 SNI pool (`relay/sites.go:34-43`). */
        val SITE_NAMES: List<String> = listOf(
            "www.balenciaga.com",
            "www.beneteau.com",
            "www.bottegaveneta.com",
            "www.choicehotels.com",
            "www.concur.com",
            "www.dell.com",
            "www.etam.com",
            "www.frenchbee.com",
            "www.fullertonhotels.com",
            "www.hansgrohe.com",
            "www.hitachi-hightech.com",
            "www.intervalworld.com",
            "www.keurigdrpepper.com",
            "www.lacoste.com",
            "www.loewe.com",
            "www.maersk.com",
            "www.maxongroup.com",
            "www.moet.com",
            "www.parkhotelgroup.com",
            "www.repsol.com",
            "www.scalemates.com",
            "www.sephora.fr",
            "www.siriusxm.com",
            "www.statsperform.com",
            "www.swarovski.com",
            "www.trivago.com",
            "www.trivago.hk",
            "www.trivago.jp",
            "www.weatherford.com"
        )

        const val SITE_CUT_FOR_MS = 24L * 3600_000L // 24h (`siteCutFor`)
        const val SITE_BEHIND_MS = 1_000L           // 1s (`siteBehind`)
        const val SITE_TRIES = 3                    // 3 unanswered hellos before rotating (`siteTries`)
        const val SITE_KEPT_MS = 5L * 60_000L       // 5m hello history (`siteKept`)
        const val SITE_LONG_MS = 30_000L            // 30s prolonged silence behind answered hello (`siteLong`)
        const val FLOW_GOES_ON = 800                // packets carried without cut -> healthy flow (`v313.90`)
        const val FLOW_LEAST = 8                    // minimum carried packets to count as a flow cut
        const val CUTS_BELIEVED = 2                 // cuts needed before believing per-kind flow cap
        const val CUTS_KEPT = 5                     // sliding cut history window per kind
        private const val MAX_PORT_SERVERS = 256

        /** Shared process-wide site pool used by default across sessions and probes. */
        val default = Sites()

        /**
         * Splits comma- and/or whitespace-separated `lookName` entries, trimming and deduplicating
         * while preserving user order (`relay/sites.go:givenNames`, v313.90).
         */
        fun givenNames(raw: String): List<String> {
            if (raw.isBlank()) return emptyList()
            val out = ArrayList<String>()
            val seen = HashSet<String>()
            for (tok in raw.split(',', ' ', '\t', '\n', '\r')) {
                val s = tok.trim()
                if (s.isNotEmpty() && seen.add(s.lowercase())) {
                    out.add(s)
                }
            }
            return out
        }

        /**
         * Redacts user-configured `lookName` entries in logs while keeping public built-in pool
         * site names readable (`relay/sites.go:said`, v313.90).
         */
        fun said(name: String, given: String): String {
            if (name.isEmpty()) return ""
            val givens = givenNames(given)
            val idx = givens.indexOfFirst { it.equals(name, ignoreCase = true) }
            if (idx >= 0) {
                return if (givens.size == 1) "<given>" else "<given#${idx + 1}>"
            }
            return name
        }

        /** Formats `(addr, port)` canonically matching Go `netip.AddrPort.String()`. */
        fun formatAddrPort(addr: InetAddress, port: Int): String {
            val host = addr.hostAddress?.substringBefore('%') ?: ""
            return if (addr is Inet6Address || host.contains(':')) {
                "[$host]:$port"
            } else {
                "$host:$port"
            }
        }

        /** Formats `host` and `port` canonically (`[ipv6]:port` or `host:port`). */
        fun formatHostPort(host: String, port: Int): String {
            val clean = host.trim().removePrefix("[").removeSuffix("]")
            return if (clean.contains(':')) "[$clean]:$port" else "$clean:$port"
        }

        /**
         * Splits `FieldPorts` (`0x13`) array on `0` into `(ownPorts, sparePorts)` matching
         * Go `relay/dialports.go:portsOf` (`PROTOCOL.md` §8.8).
         */
        fun splitPorts(said: IntArray): Pair<IntArray, IntArray> {
            val idx = said.indexOf(0)
            return if (idx >= 0) {
                said.copyOfRange(0, idx) to said.copyOfRange(idx + 1, said.size)
            } else {
                said.copyOf() to IntArray(0)
            }
        }

        /**
         * Pure deterministic HMAC-SHA256 ordering of [SITE_NAMES] for `(psk, server)`,
         * prepending any comma/whitespace-separated `given` entries if non-empty.
         * Matches Go `relay/sites.go:names` byte-for-byte.
         */
        fun orderedNames(given: String, psk: ByteArray, server: String): List<String> {
            val scores = HashMap<String, ByteArray>(SITE_NAMES.size)
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(psk, "HmacSHA256"))
            for (name in SITE_NAMES) {
                mac.reset()
                scores[name] = mac.doFinal("site $server $name".toByteArray(Charsets.UTF_8))
            }
            val sorted = SITE_NAMES.sortedWith { a, b ->
                compareUnsignedBytes(scores[a]!!, scores[b]!!)
            }
            val givens = givenNames(given)
            if (givens.isEmpty()) return sorted
            val out = ArrayList<String>(sorted.size + givens.size)
            val seen = HashSet<String>(givens.size * 2)
            for (g in givens) {
                if (seen.add(g.lowercase())) out.add(g)
            }
            for (name in sorted) {
                if (seen.add(name.lowercase())) out.add(name)
            }
            return out
        }

        internal fun compareUnsignedBytes(a: ByteArray, b: ByteArray): Int {
            val n = minOf(a.size, b.size)
            for (i in 0 until n) {
                val d = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
                if (d != 0) return d
            }
            return a.size - b.size
        }
    }

    /**
     * Per-kind flow cut tracker (`relay/sites.go:Far`, v313.90): remembers the last [CUTS_KEPT]
     * cut lengths >= [FLOW_LEAST], reports a believed limit once >= [CUTS_BELIEVED] cuts occur,
     * and clears when a flow survives >= [FLOW_GOES_ON] packets.
     */
    class Far {
        private val cuts = ArrayDeque<Int>(CUTS_KEPT + 1)

        fun recordCut(packets: Int) {
            if (packets < FLOW_LEAST) return
            while (cuts.size >= CUTS_KEPT) {
                cuts.removeFirst()
            }
            cuts.addLast(packets)
        }

        fun recordGoesOn(packets: Int = FLOW_GOES_ON) {
            if (packets < FLOW_GOES_ON) return
            cuts.clear()
        }

        fun limit(): Int {
            if (cuts.size < CUTS_BELIEVED) return 0
            var m = Int.MAX_VALUE
            for (c in cuts) {
                if (c < m) m = c
            }
            return if (m == Int.MAX_VALUE) 0 else m
        }

        val cutCount: Int get() = cuts.size

        fun snapshot(): List<Int> = cuts.toList()

        fun clear() {
            cuts.clear()
        }
    }

    private data class SiteHello(
        val to: String,
        val name: String,
        val atMs: Long,
        var answered: Boolean = false
    )

    private val lock = ReentrantLock()
    private val cutMap = LinkedHashMap<String, Long>()
    private val portsMap = LinkedHashMap<String, IntArray>()
    private var doubtName: String = ""
    private val onceMap = HashMap<String, Long>()
    private val hellos = ArrayList<SiteHello>()
    private val farMap = HashMap<String, Far>()

    /** Records a flow cut after [packets] carried packets for [kind]; returns believed limit (0 if not believed). */
    fun cut(kind: String, packets: Int): Int {
        if (kind.isEmpty()) return 0
        return lock.withLock {
            val f = farMap.getOrPut(kind) { Far() }
            f.recordCut(packets)
            f.limit()
        }
    }

    /** Records that a flow of [kind] carried >= [FLOW_GOES_ON] packets without being cut. */
    fun goesOn(kind: String, packets: Int = FLOW_GOES_ON) {
        if (kind.isEmpty() || packets < FLOW_GOES_ON) return
        lock.withLock {
            farMap[kind]?.recordGoesOn(packets)
        }
    }

    /** Returns the believed per-flow packet limit for [kind], or `0` on healthy lines. */
    fun far(kind: String): Int {
        if (kind.isEmpty()) return 0
        return lock.withLock { farMap[kind]?.limit() ?: 0 }
    }

    /** Returns currently cut-off SNI names and their cut timestamps (pruning entries > 24h). */
    fun cut(): Map<String, Long> = lock.withLock {
        pruneCutLocked(clockMs())
        LinkedHashMap(cutMap)
    }

    /**
     * Ordered candidate SNIs to ask `server` for, matching Go `Sites.names`:
     * - If `given` is non-empty, not cut/doubted, and `unanswered < SITE_TRIES`, returns `[given]`.
     * - Otherwise returns HMAC-ordered pool (with `given` first if non-empty), filtering out
     *   24h cut names and any currently doubted name (falling back to full list if all are cut).
     */
    fun names(given: String, psk: ByteArray, server: String, unanswered: Int = 0): List<String> {
        val now = clockMs()
        val cutSnap: Map<String, Long>
        val doubt: String
        lock.withLock {
            pruneCutLocked(now)
            cutSnap = HashMap(cutMap)
            doubt = doubtName
        }
        fun isOff(name: String): Boolean = cutSnap.containsKey(name) || (doubt.isNotEmpty() && name == doubt)
        val givens = givenNames(given)
        if (givens.isNotEmpty() && unanswered < SITE_TRIES) {
            val activeGiven = givens.filter { !isOff(it) }
            if (activeGiven.isNotEmpty()) {
                return activeGiven
            }
        }
        val all = orderedNames(given, psk, server)
        val active = all.filter { !isOff(it) }
        return if (active.isNotEmpty()) active else all
    }

    /**
     * Chooses the cover SNI for `path` of a session, matching Go `Config.siteOf`:
     * - Keeps `currentSite` if non-empty and still uncut.
     * - Assigns a distinct site per path `(nth + path) % names.size` when `peerElsewhere == true`,
     *   or shares path 0's site when the server did not announce `CapElsewhere`.
     */
    fun siteOf(
        given: String,
        psk: ByteArray,
        server: String,
        peerElsewhere: Boolean,
        path: Int,
        nth: Int = 0,
        currentSite: String = ""
    ): String {
        val list = names(given, psk, server, unanswered = 0)
        if (currentSite.isNotEmpty() && list.contains(currentSite)) {
            return currentSite
        }
        val effectivePath = if (peerElsewhere) maxOf(0, path) else 0
        return list[Math.floorMod(nth + effectivePath, list.size)]
    }

    /** Records an outgoing look handshake hello to `to` asking for `name`. */
    fun went(to: String, name: String) {
        if (to.isEmpty() || name.isEmpty()) return
        val now = clockMs()
        lock.withLock {
            val cutoff = now - SITE_KEPT_MS
            hellos.removeAll { it.atMs < cutoff }
            hellos.add(SiteHello(to, name, now, answered = false))
        }
    }

    /** Marks the most recent outgoing hello to `to` asking for `name` as answered. */
    fun answered(to: String, name: String) {
        if (to.isEmpty() || name.isEmpty()) return
        lock.withLock {
            for (i in hellos.indices.reversed()) {
                val h = hellos[i]
                if (h.to == to && h.name == name) {
                    h.answered = true
                    return
                }
            }
        }
    }

    /**
     * Finds the SNI whose hello went to `to` just before `sinceMs` (and not earlier than
     * `arrivedMs - SITE_BEHIND_MS`), preferring answered hellos (`relay/sites.go:behind`).
     */
    fun behind(to: String, arrivedMs: Long, sinceMs: Long): Pair<String, Boolean> = lock.withLock {
        var name = ""
        var ans = false
        val floor = if (arrivedMs > 0L) arrivedMs - SITE_BEHIND_MS else Long.MIN_VALUE
        for (h in hellos) {
            if (h.to != to || h.atMs > sinceMs || h.atMs < floor) continue
            if (h.answered || name.isEmpty()) {
                name = h.name
                ans = h.answered
            }
        }
        name to ans
    }

    /** Marks `name` as temporarily doubted (excluded from [names] while probing another port). */
    fun doubts(name: String) = lock.withLock {
        doubtName = name
    }

    /**
     * Reports whether an unanswered hello for `name` fell silent for the second time in 24h
     * (`relay/sites.go:again`).
     */
    fun again(name: String): Boolean {
        if (name.isEmpty()) return false
        val now = clockMs()
        return lock.withLock {
            val cutoff = now - SITE_CUT_FOR_MS
            val it = onceMap.entries.iterator()
            while (it.hasNext()) {
                if (it.next().value < cutoff) it.remove()
            }
            if (onceMap.containsKey(name)) {
                true
            } else {
                onceMap[name] = now
                false
            }
        }
    }

    /** Marks `name` as cut off for 24h ([SITE_CUT_FOR_MS]). */
    fun refuse(name: String) {
        if (name.isEmpty()) return
        val now = clockMs()
        lock.withLock {
            cutMap[name] = now
            pruneCutLocked(now)
        }
    }

    /** Returns cached ports (last-answered port first, plus spare ports) for `server`. */
    fun ports(server: String): IntArray = lock.withLock {
        portsMap[server]?.copyOf() ?: IntArray(0)
    }

    /** Records `ports` for `server` (deduplicated, preserving order). */
    fun keepPorts(server: String, ports: IntArray) {
        if (server.isEmpty()) return
        val dedup = ArrayList<Int>(ports.size)
        for (p in ports) {
            if (p in 1..65535 && !dedup.contains(p)) dedup.add(p)
        }
        val clean = dedup.toIntArray()
        lock.withLock {
            val cur = portsMap[server]
            if (cur != null && cur.contentEquals(clean)) return
            if (portsMap.size >= MAX_PORT_SERVERS && !portsMap.containsKey(server)) {
                portsMap.clear()
            }
            portsMap[server] = clean
        }
    }

    /** Clears all runtime cut/doubt/hello/port/far state (for isolated tests). */
    fun clear() = lock.withLock {
        cutMap.clear()
        portsMap.clear()
        doubtName = ""
        onceMap.clear()
        hellos.clear()
        farMap.clear()
    }

    private fun pruneCutLocked(nowMs: Long) {
        val cutoff = nowMs - SITE_CUT_FOR_MS
        val it = cutMap.entries.iterator()
        while (it.hasNext()) {
            if (it.next().value < cutoff) it.remove()
        }
    }
}
