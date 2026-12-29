// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.dht

import com.theslugger.tsubasa.crypto.Ed25519
import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.mesh.MeshAddr
import com.theslugger.tsubasa.mesh.MeshAddrPort
import com.theslugger.tsubasa.mesh.MeshPrefix
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Read-only BitTorrent DHT client (BEP 5 + BEP 43 `ro=1` + BEP 44 Ed25519 mutable items),
 * exact protocol parity with Go `third_party/tsubasa/internal/dht/dht.go`.
 *
 * Opens no socket of its own: transmits via [send] (the mesh door socket) and ingests
 * incoming packets via [take] so BEP 5 reflexive IP voting observes the mesh door's NAT mapping.
 */
class DHTNode(
    private val send: (MeshAddrPort, ByteArray) -> Unit,
    initialKnown: List<MeshAddrPort> = emptyList()
) {
    companion object {
        val ENTRIES = listOf(
            "router.bittorrent.com:6881",
            "router.utorrent.com:6881",
            "dht.transmissionbt.com:6881",
            "dht.libtorrent.org:25401"
        )

        val FALLBACK_IPS = listOf(
            "87.98.162.88:6881",
            "212.129.33.59:6881",
            "185.157.221.247:25401",
            "52.72.53.129:6881",
            "52.72.45.48:6881"
        )

        const val MOST_BYTES = 996
        const val COPIES = 8
        const val WIDE = 12
        const val SLOW_MS = 300L
        const val LATE_MS = 600L
        const val MOST_QUERIES = 100 - COPIES // 92
        const val WITHIN_MS = 8_000L
        const val KEEPS = 100
        const val FEW = 4
        const val MUTE = 3

        /** Canonical BEP 44 signed payload: `3:seqi<seq>e1:v<encodedV>`. */
        fun bep44SignedBytes(seq: Long, encodedV: ByteArray): ByteArray {
            val out = ByteArrayOutputStream(24 + encodedV.size)
            Bencode.writeAscii(out, "3:seqi${seq}e1:v")
            out.write(encodedV)
            return out.toByteArray()
        }

        fun sha1(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-1").digest(data)

        /** Verifies a BEP 44 mutable item response dictionary against [pubKey]. */
        fun verifyItem(says: Map<String, ByteArray>, pubKey: ByteArray): Pair<ByteArray, Long>? {
            val k = Bencode.text(says["k"]) ?: return null
            val sig = Bencode.text(says["sig"]) ?: return null
            val seq = Bencode.number(says["seq"]) ?: return null
            val rawV = says["v"] ?: return null
            val v = Bencode.text(rawV) ?: return null
            if (!k.contentEquals(pubKey) || sig.size != Ed25519.SIGNATURE_SIZE) return null
            if (!Ed25519.verify(pubKey, bep44SignedBytes(seq, rawV), sig)) return null
            return v to seq
        }
    }

    sealed class DHTException(message: String) : Exception(message) {
        class Alone : DHTException("dht: no node answers")
        class None : DHTException("dht: nothing is there")
        class Newer : DHTException("dht: what is there is newer")
        class TooLarge(size: Int) : DHTException("dht: $size bytes do not fit")
    }

    private class NodeId20(val bytes: ByteArray) {
        val isZero: Boolean get() = bytes.all { it == 0.toByte() }
        fun xor(other: NodeId20): ByteArray = ByteArray(20) { i -> (bytes[i].toInt() xor other.bytes[i].toInt()).toByte() }
        override fun equals(other: Any?): Boolean = other is NodeId20 && bytes.contentEquals(other.bytes)
        override fun hashCode(): Int = bytes.contentHashCode()

        companion object {
            val ZERO = NodeId20(ByteArray(20))
        }
    }

    private data class Host(val at: MeshAddrPort, var id: NodeId20 = NodeId20.ZERO)
    private data class Keeper(val at: MeshAddrPort, var silent: Int = 0)
    private data class QuestionKey(val to: MeshAddrPort, val tidHex: String)
    private data class Answer(val from: MeshAddrPort, val says: Map<String, ByteArray>?)
    private class Asked(val atMs: Long, val queue: LinkedBlockingQueue<Answer>)

    private class Spot(val host: Host) {
        var askedMs: Long = 0L
        var told: Boolean = false
        var token: ByteArray? = null
    }

    private class PlaceResult(
        val near: MutableList<Spot> = ArrayList(),
        var v: ByteArray? = null,
        var seq: Long = 0L
    )

    private val selfId = TsubasaCrypto.randomBytes(20)
    private val lock = ReentrantLock()
    private val out = HashMap<QuestionKey, Asked>()
    private val known = ArrayList<Host>()
    private val seen = ArrayList<MeshAddrPort>()
    private val near = HashMap<NodeId20, MutableList<Keeper>>()

    init {
        for (a in initialKnown) {
            if (Bencode.isPublicIpv4(a)) {
                known.add(Host(a))
            }
        }
    }

    fun known(): List<MeshAddrPort> = lock.withLock { known.map { it.at } }

    /** Reflexive addresses reported by responding DHT nodes, most recent first (`dht.Node.Seen`). */
    fun seenAddresses(): List<MeshAddrPort> = lock.withLock { ArrayList(seen) }

    /**
     * Reflexive NAT address observed by responding DHT nodes (`votes > 2 && 2*votes > total`).
     */
    fun seen(): MeshAddrPort? = lock.withLock {
        if (seen.isEmpty()) return@withLock null
        val votes = HashMap<MeshAddrPort, Int>()
        var best: MeshAddrPort? = null
        var bestVotes = 0
        for (a in seen) {
            val v = (votes[a] ?: 0) + 1
            votes[a] = v
            if (v > bestVotes) {
                best = a
                bestVotes = v
            }
        }
        if (best != null && bestVotes > 2 && 2 * bestVotes > seen.size) best else null
    }

    /**
     * Ingests an incoming UDP packet from [from]. Returns `true` if it belonged to DHT
     * (either a BEP 43 ignored query `y == "q"` or an answer to one of our pending requests).
     */
    fun take(from: MeshAddrPort, pkt: ByteArray): Boolean {
        if (pkt.isEmpty() || pkt[0] != 'd'.code.toByte()) return false
        val d = Bencode.dict(pkt) ?: return false
        val y = Bencode.text(d["y"])
        if (y != null && y.size == 1 && y[0] == 'q'.code.toByte()) {
            return true // BEP 43 read-only: silently drop queries
        }
        val t = Bencode.text(d["t"]) ?: return false
        if (t.size != 4) return false
        val qk = QuestionKey(from, toHex4(t))
        val asked = lock.withLock {
            val a = out.remove(qk) ?: return@withLock null
            val says = Bencode.dict(d["r"])
            val own = says?.let { Bencode.text(it["id"]) }
            if (own != null && own.size == 20) {
                known.removeAll { it.at == from }
                known.add(0, Host(from, NodeId20(own)))
                while (known.size > KEEPS) known.removeAt(known.lastIndex)
            }
            val ip = Bencode.text(d["ip"])
            if (ip != null && ip.size == 6) {
                seen.add(0, Bencode.decodeCompactAddr(ip))
                while (seen.size > 2 * COPIES) seen.removeAt(seen.lastIndex)
            }
            a to says
        } ?: return false
        asked.first.queue.offer(Answer(from, asked.second))
        return true
    }

    private fun ask(to: MeshAddrPort, queue: LinkedBlockingQueue<Answer>, verb: String, rest: ByteArray) {
        val tid = TsubasaCrypto.randomBytes(4)
        val qk = QuestionKey(to, toHex4(tid))
        lock.withLock {
            out[qk] = Asked(System.currentTimeMillis(), queue)
        }
        val buf = ByteArrayOutputStream(64 + rest.size)
        Bencode.writeAscii(buf, "d1:ad2:id20:")
        buf.write(selfId)
        buf.write(rest)
        Bencode.writeAscii(buf, "e1:q${verb.length}:${verb}2:roi1e1:t4:")
        buf.write(tid)
        Bencode.writeAscii(buf, "1:y1:qe")
        send(to, buf.toByteArray())
    }

    /** Fetches latest verified BEP 44 mutable item stored under 32-byte Ed25519 [pubKey], caching nearest keepers for [again]. */
    fun get(pubKey: ByteArray, isCancelled: () -> Boolean = { false }): Pair<ByteArray, Long> {
        val p = look(pubKey, isCancelled)
        val keepers = ArrayList<Keeper>(p.near.size)
        for (s in p.near) {
            keepers.add(Keeper(s.host.at))
        }
        val target = NodeId20(sha1(pubKey))
        lock.withLock {
            if (near.size > KEEPS) {
                near.clear()
            }
            near[target] = keepers
        }
        val v = p.v ?: throw DHTException.None()
        return v to p.seq
    }

    /**
     * Round-robin lightweight refresh querying [FEW] (4) cached nearest keepers from the last [get],
     * dropping keepers after [MUTE] (3) consecutive silences (`internal/dht/dht.go:Again`).
     * Throws [DHTException.Alone] if no keepers are cached or none answered, prompting a full [get].
     */
    fun again(publicKey: ByteArray, isCancelled: () -> Boolean = { false }): Pair<ByteArray, Long> {
        val target = NodeId20(sha1(publicKey))
        val askList = lock.withLock {
            val list = near[target] ?: return@withLock emptyList<Keeper>()
            val count = minOf(FEW, list.size)
            val picked = ArrayList<Keeper>(count)
            for (i in 0 until count) picked.add(list[i])
            val remaining = ArrayList<Keeper>(list.size - count)
            for (i in count until list.size) remaining.add(list[i])
            near[target] = remaining
            picked
        }
        val answers = LinkedBlockingQueue<Answer>()
        val told = HashSet<MeshAddrPort>()
        val rest = ByteArrayOutputStream(30).apply {
            Bencode.writeAscii(this, "6:target20:")
            write(target.bytes)
        }.toByteArray()
        for (k in askList) {
            ask(k.at, answers, "get", rest)
        }
        val deadline = System.currentTimeMillis() + LATE_MS
        var bestV: ByteArray? = null
        var bestSeq = 0L
        for (i in askList.indices) {
            if (isCancelled()) break
            val rem = deadline - System.currentTimeMillis()
            if (rem <= 0L) break
            val a = answers.poll(rem, TimeUnit.MILLISECONDS) ?: break
            told.add(a.from)
            val says = a.says
            if (says != null) {
                verifyItem(says, publicKey)?.let { (w, at) ->
                    if (bestV == null || at > bestSeq) {
                        bestV = w
                        bestSeq = at
                    }
                }
            }
        }
        lock.withLock {
            val list = near.getOrPut(target) { ArrayList() }
            for (k in askList) {
                val nextSilent = if (told.contains(k.at)) 0 else k.silent + 1
                if (nextSilent < MUTE) {
                    list.add(Keeper(k.at, nextSilent))
                }
            }
        }
        val v = bestV
        if (v != null) return v to bestSeq
        if (told.isEmpty()) throw DHTException.Alone()
        throw DHTException.None()
    }

    /** Stores a BEP 44 mutable item signed by [ed25519Key] (32B seed or 64B privkey). Returns count kept. */
    fun put(
        ed25519Key: ByteArray,
        say: () -> Pair<Long, ByteArray?>,
        isCancelled: () -> Boolean = { false }
    ): Int {
        val pub = if (ed25519Key.size == Ed25519.PRIVATE_KEY_SIZE) {
            ed25519Key.copyOfRange(32, 64)
        } else {
            Ed25519.publicKeyFromSeed(ed25519Key)
        }
        val at = look(pub, isCancelled)
        val (seq, v) = say()
        if (v == null) return 0
        if (v.size > MOST_BYTES) throw DHTException.TooLarge(v.size)
        val existingV = at.v
        if (existingV != null && (at.seq > seq || (at.seq == seq && !existingV.contentEquals(v)))) {
            throw DHTException.Newer()
        }
        val encodedV = Bencode.encodeBytes(v)
        val sig = Ed25519.sign(ed25519Key, bep44SignedBytes(seq, encodedV))
        val answers = LinkedBlockingQueue<Answer>()
        for (s in at.near) {
            val tok = s.token ?: continue
            val rest = ByteArrayOutputStream(128 + tok.size + encodedV.size)
            Bencode.writeAscii(rest, "1:k32:")
            rest.write(pub)
            Bencode.writeAscii(rest, "3:seqi${seq}e3:sig64:")
            rest.write(sig)
            Bencode.writeAscii(rest, "5:token")
            Bencode.writeBytes(rest, tok)
            Bencode.writeAscii(rest, "1:v")
            rest.write(encodedV)
            ask(s.host.at, answers, "put", rest.toByteArray())
        }
        val deadline = System.currentTimeMillis() + LATE_MS
        var kept = 0
        repeat(at.near.size) {
            if (isCancelled()) return kept
            val rem = deadline - System.currentTimeMillis()
            if (rem <= 0L) return@repeat
            val ans = answers.poll(rem, TimeUnit.MILLISECONDS) ?: return@repeat
            if (ans.says != null) kept += 1
        }
        if (kept == 0 && !isCancelled()) throw DHTException.Alone()
        return kept
    }

    private fun look(pubKey: ByteArray, isCancelled: () -> Boolean): PlaceResult {
        val target = NodeId20(sha1(pubKey))
        val all = ArrayList<Spot>()
        val by24 = HashMap<MeshAddr, Spot>()

        fun slash24(a: MeshAddrPort): MeshAddr = MeshPrefix(a.addr, 24).masked().addr

        fun addHost(h: Host) {
            if (!Bencode.isPublicIpv4(h.at)) return
            val net24 = slash24(h.at)
            val existing = by24[net24]
            when {
                existing == null -> {
                    val s = Spot(h.copy())
                    by24[net24] = s
                    all.add(s)
                }
                existing.host.at == h.at && existing.host.id.isZero && existing.askedMs == 0L -> {
                    existing.host.id = h.id
                }
            }
        }

        fun orderSpots() {
            all.sortWith { a, b ->
                if (a.host.id.isZero || b.host.id.isZero) {
                    compareUnsigned20(b.host.id.bytes, a.host.id.bytes)
                } else {
                    compareUnsigned20(a.host.id.xor(target), b.host.id.xor(target))
                }
            }
        }

        val startMs = System.currentTimeMillis()
        lock.withLock {
            out.entries.removeIf { startMs - it.value.atMs > WITHIN_MS }
            for (h in known) addHost(h)
        }
        orderSpots()

        val answers = LinkedBlockingQueue<Answer>()
        val res = PlaceResult()
        var alone = true
        var sent = 0
        val hardEndMs = startMs + WITHIN_MS

        while (!isCancelled()) {
            val now = System.currentTimeMillis()
            if (now >= hardEndMs) sent = MOST_QUERIES

            var next: Spot? = null
            val silent = ArrayList<Spot>()
            res.near.clear()
            var busy = 0
            var waits = 0
            var soon = LATE_MS

            for (s in all) {
                val since = if (s.askedMs == 0L) 0L else now - s.askedMs
                when {
                    s.askedMs == 0L -> if (next == null) next = s
                    s.token != null -> res.near.add(s)
                    s.told -> {}
                    since < SLOW_MS -> {
                        busy += 1
                        waits += 1
                        soon = minOf(soon, SLOW_MS - since)
                    }
                    since < LATE_MS -> {
                        waits += 1
                        soon = minOf(soon, LATE_MS - since)
                    }
                    else -> silent.add(s)
                }
                if (res.near.size == COPIES) break
            }

            when {
                next != null && busy < WIDE && sent < MOST_QUERIES -> {
                    val verb = if (next.host.id.isZero) "find_node" else "get"
                    next.askedMs = now
                    val rest = ByteArrayOutputStream(30)
                    Bencode.writeAscii(rest, "6:target20:")
                    rest.write(target.bytes)
                    ask(next.host.at, answers, verb, rest.toByteArray())
                    sent += 1
                    continue
                }
                waits > 0 -> {}
                res.near.size < COPIES && silent.isNotEmpty() && sent < MOST_QUERIES -> {
                    for (s in silent) s.askedMs = 0L
                    continue
                }
                alone -> throw DHTException.Alone()
                else -> return res
            }

            val waitMs = minOf(soon, maxOf(1L, hardEndMs - System.currentTimeMillis()))
            val a = answers.poll(waitMs, TimeUnit.MILLISECONDS) ?: continue
            val s = by24[slash24(a.from)] ?: continue
            s.told = true
            alone = false
            val says = a.says ?: continue
            val own = Bencode.text(says["id"])
            if (own == null || own.size != 20) continue
            if (s.host.id.isZero) {
                s.askedMs = 0L
                s.told = false
                s.token = null
            }
            s.host.id = NodeId20(own)
            s.token = Bencode.text(says["token"])
            verifyItem(says, pubKey)?.let { (v, seq) ->
                if (res.v == null || seq > res.seq) {
                    res.v = v
                    res.seq = seq
                }
            }
            val nodes = Bencode.text(says["nodes"])
            if (nodes != null) {
                var off = 0
                while (off + 26 <= nodes.size) {
                    val nid = NodeId20(nodes.copyOfRange(off, off + 20))
                    val ap = Bencode.decodeCompactAddr(nodes, off + 20)
                    addHost(Host(ap, nid))
                    off += 26
                }
            }
            orderSpots()
        }
        return res
    }

    private fun toHex4(b: ByteArray): String = buildString(8) {
        for (x in b) {
            val v = x.toInt() and 0xFF
            append("0123456789abcdef"[v ushr 4])
            append("0123456789abcdef"[v and 0x0F])
        }
    }

    private fun compareUnsigned20(a: ByteArray, b: ByteArray): Int {
        for (i in 0 until 20) {
            val d = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
            if (d != 0) return d
        }
        return 0
    }
}
