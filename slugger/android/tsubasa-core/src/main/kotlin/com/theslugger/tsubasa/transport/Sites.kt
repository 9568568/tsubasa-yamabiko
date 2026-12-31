// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.transport

import com.theslugger.tsubasa.link.LinkFields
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
        const val SITE_TRIAL_MS = 10_000L           // per-site concurrent trial guard (`siteTrial`)
        const val LOOK_STORM_MAX_PER_SEC = 12       // v314.03 cap on new look flow openings/sec
        private const val MAX_PORT_SERVERS = 256

        /** Shared process-wide site pool used by default across sessions and probes. */
        val default = Sites()

        /** Keys per-port site state (`relay/sites.go:atPort`, v313.91/v314.03). */
        fun atPort(name: String, port: Int): String = "$name:$port"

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
     * Sliding-window / token-bucket limiter capping look new-flow openings to ~12/sec (`v314.03`)
     * so a low-latency (0–1ms LAN) server that stops answering never triggers a socket storm.
     */
    class LookFlowRateLimiter(
        private val maxPerSec: Int = LOOK_STORM_MAX_PER_SEC,
        private val clockNanos: () -> Long = { System.nanoTime() }
    ) {
        private val lock = ReentrantLock()
        private val windowNanos = 1_000_000_000L
        private val stamps = LongArray(maxOf(1, maxPerSec))
        private var head = 0
        private var count = 0

        fun tryAcquire(nowNanos: Long = clockNanos()): Boolean = lock.withLock {
            pruneLocked(nowNanos)
            if (count >= stamps.size) return false
            val tail = (head + count) % stamps.size
            stamps[tail] = nowNanos
            count += 1
            true
        }

        fun waitNanos(nowNanos: Long = clockNanos()): Long = lock.withLock {
            pruneLocked(nowNanos)
            if (count < stamps.size) return 0L
            maxOf(0L, (stamps[head] + windowNanos) - nowNanos)
        }

        fun acquireBlocking(isCancelled: () -> Boolean = { false }): Boolean {
            while (!isCancelled()) {
                val now = clockNanos()
                if (tryAcquire(now)) return true
                val wait = waitNanos(now)
                if (wait <= 0L) continue
                val sleepMs = maxOf(1L, minOf(50L, (wait + 999_999L) / 1_000_000L))
                try {
                    Thread.sleep(sleepMs)
                } catch (_: InterruptedException) {
                    return false
                }
            }
            return false
        }

        fun reset() = lock.withLock {
            head = 0
            count = 0
        }

        private fun pruneLocked(nowNanos: Long) {
            val cutoff = nowNanos - windowNanos
            while (count > 0 && stamps[head] <= cutoff) {
                head = (head + 1) % stamps.size
                count -= 1
            }
        }
    }

    /** Per-port classified site view matching Go `relay/flows.go:known` (`v313.91`/`v314.03`). */
    data class KnownSites(
        val on: List<String>,
        val fresh: List<String>,
        val off: List<String>,
        val cut: Int,
        val rule: Boolean,
        val hopes: Boolean
    )

    /**
     * Per-kind flow cut & port-keyed site scoreboard (`relay/sites.go:Far`, v313.91 + v314.03):
     * - Tracks last [CUTS_KEPT] cut lengths, `atMs`, and port-keyed `on` / `off` maps (`atPort`).
     * - `count()` returns `(median, rule)` matching Go `Far.count()`.
     * - `limit()` preserved for backward compatibility with existing v313.90 callers.
     */
    class Far {
        private val cuts = ArrayDeque<Int>(CUTS_KEPT + 1)
        var atMs: Long = 0L
        val on: LinkedHashMap<String, Long> = LinkedHashMap()
        val off: LinkedHashMap<String, Long> = LinkedHashMap()

        fun recordCut(packets: Int) {
            if (packets < FLOW_LEAST) return
            appendCut(packets)
        }

        internal fun appendCut(packets: Int) {
            if (packets <= 0) return
            while (cuts.size >= CUTS_KEPT) {
                cuts.removeFirst()
            }
            cuts.addLast(packets)
        }

        fun recordGoesOn(packets: Int = FLOW_GOES_ON) {
            if (packets < FLOW_GOES_ON) return
            cuts.clear()
        }

        fun clearCuts() {
            cuts.clear()
        }

        /** Go `Far.count()` parity: median of recorded cuts and whether >= [CUTS_BELIEVED] agree within 2x. */
        fun count(): Pair<Int, Boolean> {
            if (cuts.isEmpty()) return 0 to false
            val sorted = cuts.sorted()
            val n = sorted[(sorted.size - 1) / 2]
            var agree = 0
            for (c in cuts) {
                if (c < 2 * n && n < 2 * c) agree += 1
            }
            return n to (agree >= CUTS_BELIEVED)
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
            atMs = 0L
            on.clear()
            off.clear()
        }

        fun pruneExpired(nowMs: Long) {
            if (atMs > 0L && nowMs - atMs > SITE_CUT_FOR_MS) {
                cuts.clear()
            }
            val it = off.entries.iterator()
            while (it.hasNext()) {
                if (nowMs - it.next().value > SITE_CUT_FOR_MS) it.remove()
            }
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
    private val triesMap = HashMap<String, Long>()
    private val oddMap = HashMap<String, Long>()
    private val hellos = ArrayList<SiteHello>()
    private val farMap = HashMap<String, Far>()
    val lookRateLimiter = LookFlowRateLimiter()

    private fun farLocked(kind: String, nowMs: Long): Far {
        val f = farMap.getOrPut(kind) { Far() }
        f.pruneExpired(nowMs)
        return f
    }

    /** Records a flow cut after [packets] carried packets for [kind]; returns believed limit (0 if not believed). */
    fun cut(kind: String, packets: Int): Int {
        if (kind.isEmpty()) return 0
        return lock.withLock {
            val f = farMap.getOrPut(kind) { Far() }
            f.recordCut(packets)
            f.limit()
        }
    }

    /**
     * Port-aware flow cut accounting with `odd` guard band (`relay/sites.go:cut`, v314.03):
     * - Keys `Far.on` / `Far.off` by `atPort(name, port)` (`"$name:$port"`).
     * - Guard band: `early = rule && n < 2 * LinkFields.spends(usual)`, `past = rule && n >= 2 * usual`.
     * - A single early cut (e.g. reused port) or single cut of an `on` site records `odd[kind+at]`
     *   and does NOT blacklist the site for 24h; a repeated early cut only cools off for `fell - since`.
     * - A `past` cut never pollutes `cuts` or `off`.
     */
    fun cut(kind: String, name: String, port: Int, n: Int, begunMs: Long, fellMs: Long) {
        if (kind.isEmpty()) return
        lock.withLock {
            val f = farLocked(kind, fellMs)
            val at = atPort(name, port)
            if (f.atMs > begunMs) return
            f.atMs = fellMs
            val (usual, rule) = f.count()
            val early = rule && n < 2 * LinkFields.spends(usual)
            val past = rule && n >= 2 * usual
            if (n > 0 && !past && (!early || name.isEmpty())) {
                f.appendCut(n)
            }
            val oddKey = kind + at
            val since = oddMap[oddKey]
            val again = since != null
            val wasOn = f.on.containsKey(at)
            when {
                name.isEmpty() || n >= FLOW_GOES_ON || past -> {}
                !again && (early || wasOn) -> {
                    oddMap[oddKey] = fellMs
                }
                else -> {
                    f.on.remove(at)
                    if (early) {
                        val elapsed = maxOf(0L, fellMs - (since ?: fellMs))
                        f.off[at] = fellMs + elapsed - SITE_CUT_FOR_MS
                    } else {
                        f.off[at] = fellMs
                        oddMap.remove(oddKey)
                        triesMap.remove(name)
                    }
                }
            }
        }
    }

    /** Records that a flow of [kind] carried >= [FLOW_GOES_ON] packets without being cut. */
    fun goesOn(kind: String, packets: Int = FLOW_GOES_ON) {
        if (kind.isEmpty() || packets < FLOW_GOES_ON) return
        lock.withLock {
            farMap[kind]?.recordGoesOn(packets)
        }
    }

    /**
     * Port-aware `goesOn` (`relay/sites.go:goesOn`, v314.03): records `atPort(name, port)` as working,
     * clears `off` and `odd` entries for that `(kind, name, port)`, and returns whether cuts are a rule.
     */
    fun goesOn(kind: String, name: String, port: Int): Boolean {
        if (kind.isEmpty() || name.isEmpty()) return false
        val now = clockMs()
        return lock.withLock {
            val f = farLocked(kind, now)
            val (_, rule) = f.count()
            if (!rule) {
                f.clearCuts()
            }
            val at = atPort(name, port)
            f.on[at] = now
            f.off.remove(at)
            oddMap.remove(kind + at)
            triesMap.remove(name)
            rule
        }
    }

    /** Returns the believed per-flow packet limit for [kind], or `0` on healthy lines. */
    fun far(kind: String): Int {
        if (kind.isEmpty()) return 0
        return lock.withLock { farMap[kind]?.limit() ?: 0 }
    }

    /** Returns `(median, rule)` from `Far.count()` for [kind], pruning stale entries (> 24h). */
    fun farCount(kind: String): Pair<Int, Boolean> {
        if (kind.isEmpty()) return 0 to false
        val now = clockMs()
        return lock.withLock { farLocked(kind, now).count() }
    }

    /** Returns whether `atPort(name, port)` is currently marked `on` for [kind]. */
    fun isSiteOn(kind: String, name: String, port: Int): Boolean {
        val now = clockMs()
        return lock.withLock { farLocked(kind, now).on.containsKey(atPort(name, port)) }
    }

    /** Returns whether `atPort(name, port)` is currently marked `off` for [kind]. */
    fun isSiteOff(kind: String, name: String, port: Int): Boolean {
        val now = clockMs()
        return lock.withLock { farLocked(kind, now).off.containsKey(atPort(name, port)) }
    }

    /** Returns whether `(kind, name, port)` is currently tracked in the `odd` guard-band map. */
    fun isSiteOdd(kind: String, name: String, port: Int): Boolean = lock.withLock {
        oddMap.containsKey(kind + atPort(name, port))
    }

    /**
     * Port-aware site classification (`relay/flows.go:knows`, v313.91/v314.03):
     * partitions candidate names into `on`, `fresh`, and `off` keyed by `atPort(name, port)`.
     * Any newly given name not in `off[atPort]` sets `hopes = true` so it is tried immediately.
     */
    fun knows(
        kind: String,
        given: String,
        psk: ByteArray,
        server: String,
        port: Int,
        unanswered: Int = 0
    ): KnownSites {
        val now = clockMs()
        val cut: Int
        val rule: Boolean
        val onKeys: Set<String>
        val offKeys: Set<String>
        lock.withLock {
            val f = farLocked(kind, now)
            val c = f.count()
            cut = c.first
            rule = c.second
            onKeys = HashSet(f.on.keys)
            offKeys = HashSet(f.off.keys)
        }
        val givens = givenNames(given)
        val givenLower = givens.map { it.lowercase() }.toSet()
        var effUnanswered = unanswered
        if (rule && givens.isNotEmpty() && givens.all { offKeys.contains(atPort(it, port)) }) {
            effUnanswered = maxOf(effUnanswered, SITE_TRIES * givens.size)
        }
        val onList = ArrayList<String>()
        val freshList = ArrayList<String>()
        val offList = ArrayList<String>()
        var hopes = false
        for (name in names(given, psk, server, effUnanswered)) {
            val at = atPort(name, port)
            when {
                onKeys.contains(at) -> onList.add(name)
                offKeys.contains(at) -> offList.add(name)
                else -> {
                    freshList.add(name)
                    if (givenLower.contains(name.lowercase())) hopes = true
                }
            }
        }
        return KnownSites(onList, freshList, offList, cut, rule, hopes)
    }

    /**
     * Ordered candidate SNIs for `(kind, port)` prioritizing:
     * 1. Known-working `on` sites at `port`;
     * 2. Newly given (`hopes`) fresh sites tried immediately even when `rule == true`;
     * 3. Other `fresh` sites;
     * 4. `off` sites only as last resort.
     */
    fun namesForPort(
        kind: String,
        given: String,
        psk: ByteArray,
        server: String,
        port: Int,
        unanswered: Int = 0
    ): List<String> {
        val k = knows(kind, given, psk, server, port, unanswered)
        val open = ArrayList<String>(k.on.size + k.fresh.size)
        open.addAll(k.on)
        if (k.hopes) {
            val givens = givenNames(given).map { it.lowercase() }.toSet()
            for (f in k.fresh) if (givens.contains(f.lowercase())) open.add(f)
            for (f in k.fresh) if (!givens.contains(f.lowercase())) open.add(f)
        } else if (!k.rule || k.cut >= FLOW_GOES_ON) {
            open.addAll(k.fresh)
        } else if (open.isEmpty()) {
            open.addAll(k.fresh)
        }
        if (open.isNotEmpty()) return open
        if (k.fresh.isNotEmpty()) return k.fresh
        return if (k.off.isNotEmpty()) k.off else orderedNames(given, psk, server)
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

    /** Clears all runtime cut/doubt/hello/port/far/odd/rate state (for isolated tests). */
    fun clear() = lock.withLock {
        cutMap.clear()
        portsMap.clear()
        doubtName = ""
        onceMap.clear()
        triesMap.clear()
        oddMap.clear()
        hellos.clear()
        farMap.clear()
        lookRateLimiter.reset()
    }

    private fun pruneCutLocked(nowMs: Long) {
        val cutoff = nowMs - SITE_CUT_FOR_MS
        val it = cutMap.entries.iterator()
        while (it.hasNext()) {
            if (it.next().value < cutoff) it.remove()
        }
    }
}
