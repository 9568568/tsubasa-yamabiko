// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.mesh

import com.theslugger.tsubasa.crypto.TsubasaCrypto
import java.io.ByteArrayOutputStream
import java.security.MessageDigest

/** 8-byte SHA-256 map state digest (`mesh.Digest`). */
class MeshDigest(bytes: ByteArray) {
    val bytes: ByteArray = bytes.copyOf()

    init {
        require(this.bytes.size == SIZE) { "mesh: digest must be 8 bytes" }
    }

    fun toHex(): String = buildString(16) {
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            append("0123456789abcdef"[v ushr 4])
            append("0123456789abcdef"[v and 0x0F])
        }
    }

    override fun toString(): String = toHex()

    override fun equals(other: Any?): Boolean =
        this === other || (other is MeshDigest && bytes.contentEquals(other.bytes))

    override fun hashCode(): Int = bytes.contentHashCode()

    companion object {
        const val SIZE = 8
        val ZERO = MeshDigest(ByteArray(SIZE))
    }
}

/** Signed message envelope with `(serial/version, SHA-256[:4] tie-breaker)` (`mesh.said`). */
data class MeshSaid(
    val raw: ByteArray? = null,
    val n: Long = 0L,     // uint32
    val check: Long = 0L  // uint32
) {
    fun after(other: MeshSaid): Boolean {
        val c = n.compareTo(other.n)
        return if (c != 0) c > 0 else check > other.check
    }

    fun isSame(other: MeshSaid): Boolean = n == other.n && check == other.check

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is MeshSaid) return false
        return n == other.n && check == other.check &&
            ((raw == null && other.raw == null) || (raw != null && other.raw != null && raw.contentEquals(other.raw)))
    }

    override fun hashCode(): Int = 31 * (31 * n.hashCode() + check.hashCode()) + (raw?.contentHashCode() ?: 0)

    companion object {
        val EMPTY = MeshSaid()

        fun hashed(raw: ByteArray, n: Long): MeshSaid {
            val sum = MessageDigest.getInstance("SHA-256").digest(raw)
            val check = ((sum[0].toLong() and 0xFFL) shl 24) or
                ((sum[1].toLong() and 0xFFL) shl 16) or
                ((sum[2].toLong() and 0xFFL) shl 8) or
                (sum[3].toLong() and 0xFFL)
            return MeshSaid(raw.copyOf(), n and 0xFFFF_FFFFL, check)
        }
    }
}

/** Map entry key: `(target node ID, signer ID or MeshID.OF_RECORD)`. */
data class MeshEntry(val of: MeshID, val by: MeshID) : Comparable<MeshEntry> {
    override fun compareTo(other: MeshEntry): Int {
        val c = of.compareTo(other.of)
        return if (c != 0) c else by.compareTo(other.by)
    }

    companion object {
        const val LINE_LEN = 2 * 8 + 2 * 4 // 24 bytes
        val MIN = MeshEntry(MeshID.ZERO, MeshID.ZERO)
        val MAX = MeshEntry(MeshID.OF_RECORD, MeshID.OF_RECORD)
    }
}

/** Public view of a mesh node (`mesh.Node`). */
data class MeshNode(
    val id: MeshID,
    val cert: MeshCert = MeshCert(),
    val said: MeshRecord = MeshRecord(),
    val inside: MeshAddr? = null
)

/** Permission check kind (`mesh.Kind`). */
enum class MeshKind {
    ITS_OWN,
    BEHIND_IT,
    OUT_OF_IT,
    ITS_KEEPER
}

/** Pending map frame batch for a neighbor (`mesh.Out`). */
data class MeshOut(
    val to: MeshID,
    val messages: List<ByteArray>,
    val packed: ByteArray
)

/**
 * Pure deterministic CRDT membership, trust-chain, gossip sync, invitation, guest-scoping,
 * and deterministic inside-IPv4 state machine — 1:1 wire and semantic parity with Go `third_party/tsubasa/mesh/`.
 *
 * Not thread-safe on its own; callers synchronize externally (e.g. `MeshRuntime`).
 */
class MeshMap internal constructor(
    val net: MeshNetwork,
    internal val key: MeshKey
) {
    val self: MeshID = key.id()

    internal class Word(val said: MeshSaid, val cert: MeshCert)

    internal class InternalNode(val id: MeshID) {
        val by: MutableMap<MeshID, Word> = HashMap()
        var cert: MeshCert = MeshCert()
        var isIn: Boolean = false
        var hint: Boolean = false
        var rec: MeshRecord = MeshRecord()
        var recRaw: MeshSaid = MeshSaid.EMPTY
        var shared: ByteArray? = null

        val isGuest: Boolean
            get() = isIn && (cert.can and MeshRights.INVITED.inv()) == 0

        fun reached(): MeshAddrPort? {
            if (cert.at.isNotEmpty()) return cert.at[0]
            var best: MeshAddrPort? = null
            for (p in rec.at) {
                if (!p.seen && !p.near && (best == null || p.addr.addr.is4)) {
                    best = p.addr
                }
            }
            return best
        }

        fun cloneNode(): InternalNode {
            val c = InternalNode(id)
            c.by.putAll(by)
            c.cert = cert
            c.isIn = isIn
            c.hint = hint
            c.rec = rec
            c.recRaw = recRaw
            c.shared = null
            return c
        }
    }

    internal class Door(val key: MeshKey, val rank: Long)
    private data class Change(val was: MeshDigest, val what: MeshEntry)
    private class InsideTable(val of: Map<MeshID, MeshAddr>, val isOf: Map<MeshAddr, MeshID>)
    private data class Signer(val rank: Long, val can: Int)

    private class Neighbour(var link: MeshLink) {
        var have: MeshDigest = MeshDigest.ZERO
        var told: Boolean = false
        val owes: MutableSet<MeshEntry> = LinkedHashSet()
        val shows: MutableMap<MeshEntry, Boolean> = HashMap()
        var dueMs: Long = 0L // 0 means unset
        var tries: Int = 0

        fun rttMs(): Long = if (link.rttMicros <= 0L) RTT_UNKNOWN_MS else maxOf(1L, link.rttMicros / 1000L)

        fun waitNext(nowMs: Long) {
            val base = maxOf(2L * rttMs(), LEAST_WAIT_MS)
            val shift = (tries - 4).coerceIn(0, 10)
            val delay = minOf(base shl shift, MOST_WAIT_MS)
            dueMs = nowMs + delay
            tries += 1
        }
    }

    internal val nodes: MutableMap<MeshID, InternalNode> = HashMap()
    private var sum: MeshDigest = MeshDigest.ZERO
    private val past = ArrayList<Change>()
    private val near: MutableMap<MeshID, Neighbour> = HashMap()
    private var places: InsideTable? = null
    private var takenHook: ((MeshAddr, MeshID) -> Boolean)? = null
    internal var door: Door? = null
    internal var findsEnabled: Boolean = false

    private var atPlaces: List<MeshPlace> = emptyList()
    private var wantsIds: List<MeshID> = emptyList()
    private var runsStr: String = ""
    private var saidRec: MeshRecord = MeshRecord()
    private var spoke: Boolean = false
    private var over: Boolean = false
    private var saidAtMs: Long = 0L
    private var sayAtMs: Long = 0L
    internal var clockMs: Long = 0L
    var signedCount: Int = 0
        private set

    fun digest(): MeshDigest = sum
    fun isIn(): Boolean = door == null
    fun asId(): MeshID = door?.key?.id() ?: self
    fun setFinds(enabled: Boolean) { findsEnabled = enabled }
    fun setTaken(hook: ((MeshAddr, MeshID) -> Boolean)?) {
        takenHook = hook
        places = null
    }

    internal fun tick(nowMs: Long) {
        if (nowMs > clockMs || (nowMs > 0L && clockMs - nowMs > 60_000L)) {
            clockMs = nowMs
        }
    }

    internal fun sortedNodes(): List<InternalNode> = nodes.values.sortedBy { it.id }

    private fun entries(shown: (MeshEntry) -> Boolean): List<MeshEntry> {
        val out = ArrayList<MeshEntry>()
        for (n in nodes.values) {
            for (by in n.by.keys) {
                val e = MeshEntry(n.id, by)
                if (shown(e)) out.add(e)
            }
            if (n.recRaw.raw != null) {
                val e = MeshEntry(n.id, MeshID.OF_RECORD)
                if (shown(e)) out.add(e)
            }
        }
        out.sort()
        return out
    }

    private fun held(e: MeshEntry): MeshSaid {
        val n = nodes[e.of] ?: return MeshSaid.EMPTY
        return if (e.by == MeshID.OF_RECORD) n.recRaw else (n.by[e.by]?.said ?: MeshSaid.EMPTY)
    }

    private fun appendLine(out: ByteArrayOutputStream, e: MeshEntry) {
        val s = held(e)
        out.write(e.of.bytes)
        out.write(e.by.bytes)
        writeBE32(out, s.n)
        writeBE32(out, s.check)
    }

    private fun computeDigest(shown: (MeshEntry) -> Boolean): MeshDigest {
        val md = MessageDigest.getInstance("SHA-256")
        val buf = ByteArrayOutputStream(MeshEntry.LINE_LEN)
        for (e in entries(shown)) {
            buf.reset()
            appendLine(buf, e)
            md.update(buf.toByteArray())
        }
        return MeshDigest(md.digest().copyOfRange(0, MeshDigest.SIZE))
    }

    // ---- Deterministic Rank-Ordered CRDT Settlement (`order.go`) ----

    internal fun settle() {
        val all = ArrayList<Word>()
        for (n in nodes.values) {
            n.isIn = false
            all.addAll(n.by.values)
        }
        all.sortWith(compareBy<Word>({ it.cert.rank }, { it.cert.key.id() }, { it.cert.by }))

        val signers = HashMap<MeshID, Signer>()
        signers[MeshID.ZERO] = Signer(0L, MeshRights.ALL)
        val names = HashSet<String>()
        val invites = ArrayList<InternalNode>()
        val brought = HashMap<MeshID, Word?>()

        fun of(w: Word): InternalNode = nodes[w.cert.key.id()]!!

        fun stand(n: InternalNode, holds: Word, baseCert: MeshCert) {
            var c = baseCert
            if ((c.can and (MeshRights.REVOKED or MeshRights.INVITED)) == 0) {
                val own = n.by[n.id]
                if (own != null && own.said.after(holds.said)) {
                    c = c.copy(name = own.cert.name, at = own.cert.at)
                }
                val orig = c.name
                var candidate = orig
                var suffix = 2
                while (names.contains(candidate)) {
                    val end = "-$suffix"
                    candidate = orig.take(minOf(orig.length, 63 - end.length)) + end
                    suffix += 1
                }
                c = c.copy(name = candidate)
                names.add(candidate)
            }
            when {
                (c.can and MeshRights.REVOKED) != 0 -> {}
                (c.can and MeshRights.INVITED) != 0 -> invites.add(n)
                (c.can and MeshRights.ADMIT) != 0 -> signers[n.id] = Signer(c.rank, c.can)
            }
            n.cert = c
            n.isIn = true
        }

        fun counts(w: Word, rank: Long): Boolean {
            val s = signers[w.cert.by] ?: return false
            return s.rank < minOf(rank, w.cert.rank)
        }

        var more = true
        while (more) {
            for (w in all) {
                val n = of(w)
                val rank = w.cert.rank
                if (n.isIn || !counts(w, rank)) continue
                var last: Word? = null
                for (cand in n.by.values) {
                    if (counts(cand, rank) && (last == null || cand.said.after(last.said))) {
                        last = cand
                    }
                }
                if (last == null) continue
                val s = signers[last.cert.by]!!
                val cappedCan = last.cert.can and (s.can or MeshRights.RELAY or MeshRights.EXIT or MeshRights.INVITED or MeshRights.REVOKED)
                val filteredOnly = last.cert.only.filter { g ->
                    (s.can and MeshRights.OPEN) != 0 && (g.what != MeshCert.ANYWHERE || (s.can and MeshRights.LEAVE) != 0)
                }
                val c = last.cert.copy(rank = rank, can = cappedCan, only = filteredOnly)
                stand(n, last, c)
            }
            more = false
            for (inv in invites) {
                if (brought.containsKey(inv.id)) continue
                var first: Word? = null
                for (w in all) {
                    val target = of(w)
                    val eligible = w.cert.by == inv.id &&
                        (w.cert.can and (MeshRights.REVOKED or MeshRights.INVITED)) == 0 &&
                        inv.cert.rank < w.cert.rank &&
                        (!target.isIn || inv.cert.rank < target.cert.rank)
                    if (eligible && (first == null || first.said.after(w.said))) {
                        first = w
                    }
                }
                brought[inv.id] = first
                if (first != null && !of(first).isIn) {
                    val c = first.cert.copy(
                        can = first.cert.can and (inv.cert.can and MeshRights.INVITED.inv()),
                        only = inv.cert.only
                    )
                    stand(of(first), first, c)
                    more = true
                    break
                }
            }
        }

        for ((id, n) in nodes) {
            val it = n.by.entries.iterator()
            while (it.hasNext()) {
                val (by, w) = it.next()
                val invitedWord = brought[by]
                val own = (by == id) && ((n.cert.can and (MeshRights.REVOKED or MeshRights.INVITED)) == 0)
                val drop = (!n.isIn && id != self) ||
                    (n.isIn && !counts(w, n.cert.rank) && !(invitedWord != null && invitedWord.said.isSame(w.said)) && !own)
                if (drop) it.remove()
            }
            when {
                n.isIn -> n.hint = false
                n.hint -> {}
                id == self -> n.cert = n.cert.copy(can = 0)
                else -> n.cert = n.cert.copy(can = MeshRights.REVOKED)
            }
            if (!n.isIn || (n.cert.can and (MeshRights.REVOKED or MeshRights.INVITED)) != 0) {
                n.rec = MeshRecord()
                n.recRaw = MeshSaid.EMPTY
            }
        }
        places = null
    }

    private fun cloneMap(): MeshMap {
        val c = MeshMap(net, key)
        for ((id, n) in nodes) {
            c.nodes[id] = n.cloneNode()
        }
        return c
    }

    internal fun better(e: MeshEntry, a: MeshSaid, b: MeshSaid): Boolean {
        val signerNode = nodes[e.by]
        if (signerNode != null && (signerNode.cert.can and MeshRights.INVITED) != 0 && a.raw != null && b.n != 0L) {
            return b.after(a)
        }
        return a.after(b)
    }

    private fun signerOf(c: MeshCert): ByteArray? {
        if (c.by.isZero) return net.owner
        val n = nodes[c.by] ?: return null
        if (!n.isIn || (n.cert.can and MeshRights.REVOKED) != 0) return null
        val own = c.by == c.key.id() && (n.cert.can and MeshRights.INVITED) == 0
        if (own || ((n.cert.can and (MeshRights.ADMIT or MeshRights.INVITED)) != 0 && n.cert.rank < c.rank)) {
            return n.cert.key.sign
        }
        return null
    }

    // ---- Signing, Changing & Cascading Revocation (`order.go`) ----

    fun change(cert: MeshCert, asOwner: MeshOwner? = null, nowMs: Long = System.currentTimeMillis()) {
        val (signedCert, signKey) = prepareSign(cert, asOwner, nowMs)
        val raw = signedCert.sign(net, signKey)
        val changed = add(raw, nowMs)
        if (!changed) {
            throw IllegalStateException("mesh: what was signed of ${signedCert.name} does not hold: there is a later word")
        }
    }

    private fun prepareSign(orig: MeshCert, asOwner: MeshOwner?, nowMs: Long): Pair<MeshCert, ByteArray> {
        val me = nodes[self]
        val id = orig.key.id()
        val s: Signer
        val signKey: ByteArray
        val by: MeshID
        if (asOwner != null) {
            if (asOwner.net() != net) {
                throw IllegalArgumentException("mesh: that is another network's key")
            }
            s = Signer(0L, MeshRights.ALL)
            signKey = asOwner.privateKey64
            by = MeshID.ZERO
        } else {
            if (me == null) throw IllegalStateException("mesh: self node not found")
            s = Signer(me.cert.rank, me.cert.can)
            signKey = key.signPrivate64
            by = self
        }

        val own = asOwner == null && id == self
        if (own && me != null && (orig.can != me.cert.can || orig.behind != me.cert.behind || orig.only != me.cert.only)) {
            throw IllegalArgumentException("mesh: what this machine may do, and what is behind it, is for one that came before it to say")
        }
        if ((asOwner == null && (me == null || !me.isIn)) || (!own && (s.can and MeshRights.ADMIT) == 0)) {
            throw IllegalArgumentException("mesh: this machine may not say who is in the network, or as what")
        }

        var serial = maxOf(0L, nowMs / 1000L)
        var rank = 0L
        val existing = nodes[id]
        if (existing != null && existing.isIn) {
            rank = existing.cert.rank
            if (rank <= s.rank && !own) {
                throw IllegalArgumentException("mesh: ${existing.cert.name} came before this machine, and is not its to change")
            }
            for (w in existing.by.values) {
                serial = maxOf(serial, w.said.n + 1L)
            }
        } else {
            for (n in nodes.values) {
                rank = maxOf(rank, n.cert.rank + 1L)
            }
        }

        val finalCert = if (own) {
            MeshCert(rank = 0L, serial = serial, can = 0, key = orig.key, by = self, name = orig.name, at = orig.at)
        } else {
            orig.copy(rank = rank, serial = serial, by = by)
        }
        return finalCert to signKey
    }

    internal fun validateGives(c: MeshCert, asOwner: MeshOwner?) {
        for (g in c.only) {
            if (!MeshCert.goodWhat(g.what)) {
                throw IllegalArgumentException(
                    "mesh: \"${g.what}\" is nothing to be given: :PORT, udp::PORT, ADDRESS:PORT behind the machine, or * for the internet by it"
                )
            }
            val of = nodes[g.of]
            val needRight = if (g.what == MeshCert.ANYWHERE) MeshRights.LEAVE else MeshRights.OPEN
            when {
                of == null || !of.isIn || of.isGuest || (of.cert.can and (MeshRights.INVITED or MeshRights.REVOKED)) != 0 ->
                    throw IllegalArgumentException("mesh: the network has no machine ${g.of} to have something of")
                g.what == MeshCert.ANYWHERE && (of.cert.can and MeshRights.EXIT) == 0 ->
                    throw IllegalArgumentException("mesh: ${of.cert.name} takes nobody's traffic out")
                asOwner == null && ((nodes[self]?.cert?.can ?: 0) and needRight) == 0 ->
                    throw IllegalArgumentException("mesh: this machine may not have that itself, and so not give it")
            }
            val addrPort = MeshAddrPort.parse(g.what.removePrefix("udp:"))
            if (addrPort != null && of.cert.behind.none { it.contains(addrPort.addr) }) {
                throw IllegalArgumentException("mesh: ${addrPort.addr} is on no network that is said to be behind ${of.cert.name}")
            }
        }
    }

    /** Returns machines that would fall out along with [id] if [id] is revoked (`Map.With`). */
    fun withOut(id: MeshID): List<MeshNode> =
        along(id).filter { (it.cert.can and MeshRights.INVITED) == 0 }

    private fun along(id: MeshID): List<MeshNode> {
        val without = cloneMap()
        for (n in without.nodes.values) {
            n.by.remove(id)
        }
        without.settle()
        return those { n ->
            n.isIn && n.id != id && (n.cert.can and MeshRights.REVOKED) == 0 && !(without.nodes[n.id]?.isIn ?: false)
        }
    }

    /** Cascading revocation matching Go `Map.PutOut`. */
    fun putOut(id: MeshID, stay: List<MeshID> = emptyList(), asOwner: MeshOwner? = null, nowMs: Long = System.currentTimeMillis()) {
        val target = nodes[id]
        if (target == null || !target.isIn) {
            throw IllegalArgumentException("mesh: the network has no machine $id")
        }
        val outCert = MeshCert(key = target.cert.key, name = target.cert.name, can = MeshRights.REVOKED)
        prepareSign(outCert, asOwner, nowMs) // validate permission before mutating

        val downstream = along(id).sortedByDescending { it.cert.rank }
        val staySet = stay.toSet()
        for (x in downstream) {
            val c = if (staySet.contains(x.id)) {
                x.cert
            } else {
                MeshCert(
                    key = x.cert.key,
                    name = x.cert.name,
                    can = MeshRights.REVOKED or (x.cert.can and MeshRights.INVITED)
                )
            }
            change(c, asOwner, nowMs)
        }
        change(outCert, asOwner, nowMs)
    }

    // ---- Invitations & Scoped Guest Shares (`invite.go`, `guest.go`) ----

    internal fun ended(id: MeshID, nowMs: Long): Boolean {
        val inv = nodes[id] ?: return false
        if ((inv.cert.can and MeshRights.INVITED) == 0) return false
        if ((inv.cert.can and MeshRights.REVOKED) != 0) return true
        for (n in nodes.values) {
            if (n.by.containsKey(id) && (n.recRaw.raw != null || (n.cert.can and MeshRights.REVOKED) != 0)) {
                return true
            }
        }
        return nowMs > inv.cert.untilMs()
    }

    /**
     * Generates a 1-machine 24-hour `tsubasa-join:` invitation (`can != 0`) or
     * `tsubasa-share:` scoped guest share (`can == 0 && only.isNotEmpty()`).
     */
    fun invite(
        can: Int,
        only: List<MeshGrant> = emptyList(),
        at: List<MeshAddrPort> = emptyList(),
        asOwner: MeshOwner? = null,
        nowMs: Long = System.currentTimeMillis()
    ): String {
        if (at.isNotEmpty() && asOwner != null) {
            throw IllegalArgumentException("mesh: a machine is called by the one that signs its invitation, and not by the network's key")
        }
        if (can == 0 && (only.isEmpty() || at.isNotEmpty())) {
            throw IllegalArgumentException("mesh: a guest is given something, and calls by itself")
        }
        val baseCert = MeshCert(name = "invitation", can = MeshRights.INVITED or can, only = only, at = at)
        validateGives(baseCert, asOwner)

        val secret = TsubasaCrypto.randomBytes(INVITE_SECRET_LEN)
        val invKey = secretOf(secret)
        val callsBuf = ByteArrayOutputStream(160)
        var count = 0
        fun addCallEntry(n: InternalNode, addr: MeshAddrPort?) {
            callsBuf.write(n.id.bytes)
            callsBuf.write(n.cert.key.agree)
            count += 1
            if (addr == null) {
                callsBuf.write(0)
            } else {
                writeAddr(callsBuf, addr.addr)
                writeBE16(callsBuf, addr.port)
            }
        }

        if (at.isNotEmpty()) {
            addCallEntry(nodes[self]!!, null)
        }
        val probeNode = InternalNode(invKey.id()).apply {
            isIn = true
            cert = baseCert
        }
        val sorted = sortedNodes()
        for (wantNear in listOf(true, false)) {
            for (n in sorted) {
                val r = n.reached()
                if (r != null && count < INVITE_CALLS &&
                    wantNear == (n.id == self || near.containsKey(n.id)) &&
                    (n.cert.can and (MeshRights.REVOKED or MeshRights.INVITED)) == 0 &&
                    deal(probeNode, n)
                ) {
                    addCallEntry(n, r)
                }
            }
        }
        if (count == 0 && findsEnabled) {
            for (n in sorted) {
                val hasGrant = only.any { it.of == n.id }
                if (count < INVITE_CALLS && ((can != 0 && n.id == self) || (can == 0 && hasGrant))) {
                    addCallEntry(n, null)
                }
            }
        }
        if (count == 0) {
            throw IllegalStateException(ERR_NOBODY)
        }

        val fullCert = baseCert.copy(key = invKey.public)
        change(fullCert, asOwner, nowMs)

        val payload = ByteArrayOutputStream(32 + INVITE_SECRET_LEN + 4 + callsBuf.size())
        payload.write(net.owner)
        payload.write(secret)
        writeBE32(payload, nodes[invKey.id()]!!.cert.rank)
        payload.write(callsBuf.toByteArray())
        val prefix = if (can == 0) MeshText.SHARE_LINE else MeshText.INVITE_LINE
        return MeshText.formatLine(prefix, payload.toByteArray())
    }

    fun cameBy(line: String): Boolean {
        val invMap = try { invited(line, key) } catch (_: Exception) { return false }
        val me = nodes[self] ?: return false
        val invId = invMap.door!!.key.id()
        return me.by.containsKey(invId) || (door != null && door!!.key.public == invMap.door!!.key.public)
    }

    internal fun arrive(name: String, nowMs: Long) {
        val d = door ?: throw IllegalStateException("mesh: no pending invitation")
        val c = MeshCert(
            rank = d.rank + 1L,
            serial = maxOf(0L, nowMs / 1000L),
            can = MeshRights.OWN or MeshRights.SERVES,
            key = key.public,
            by = d.key.id(),
            name = name
        )
        val raw = c.sign(net, d.key.signPrivate64)
        val n = InternalNode(self)
        n.by[c.by] = Word(MeshSaid.hashed(raw, c.serial), c)
        n.cert = c
        nodes[self] = n
        settle()
        sum = computeDigest { true }
    }

    private fun enter(nowMs: Long) {
        val d = door ?: return
        val me = nodes[self] ?: return
        if (!me.isIn) return
        var known = me.cert.by != d.key.id()
        if (!known) {
            for (nb in near.values) {
                if (nb.told && nb.have == digestFor(nb.link.to)) {
                    known = true
                    break
                }
            }
        }
        if (known) {
            door = null
            for (n in nodes.values) n.shared = null
            weigh(nowMs)
        }
    }

    internal fun tidy(nowMs: Long) {
        val me = nodes[self] ?: return
        if (!me.isIn || (me.cert.can and MeshRights.ADMIT) == 0) return
        val isFirst = nodes.values.all { n ->
            (n.cert.can and (MeshRights.ADMIT or MeshRights.INVITED or MeshRights.REVOKED)) != MeshRights.ADMIT ||
                n.cert.rank >= me.cert.rank
        }
        for (inv in sortedNodes()) {
            if ((inv.cert.can and (MeshRights.INVITED or MeshRights.REVOKED)) != MeshRights.INVITED ||
                inv.cert.rank <= me.cert.rank ||
                (inv.cert.by != self && !(isFirst && inv.cert.by.isZero))
            ) continue

            for (n in sortedNodes()) {
                val w = n.by[inv.id]
                if (w != null && n.isIn && n.cert.by == inv.id) {
                    val promotedCan = w.cert.can and (inv.cert.can and MeshRights.INVITED.inv())
                    val promotedAt = n.cert.at.ifEmpty { inv.cert.at }
                    try {
                        change(n.cert.copy(can = promotedCan, at = promotedAt), null, nowMs)
                    } catch (_: Exception) {}
                }
            }
            if (ended(inv.id, nowMs)) {
                try {
                    change(
                        MeshCert(key = inv.cert.key, name = inv.cert.name, can = MeshRights.INVITED or MeshRights.REVOKED),
                        null,
                        nowMs
                    )
                } catch (_: Exception) {}
            }
        }
    }

    // ---- Guest Scoping & Visibility (`guest.go`) ----

    internal fun deal(a: InternalNode, b: InternalNode): Boolean = when {
        a.isGuest && b.isGuest -> false
        a.isGuest -> calls(a, b)
        b.isGuest -> calls(b, a)
        else -> true
    }

    private fun calls(guest: InternalNode, n: InternalNode): Boolean {
        if (guest.cert.only.any { it.of == n.id }) return true
        fun isRelay(x: InternalNode): Boolean =
            x.isIn && (x.cert.can and (MeshRights.RELAY or MeshRights.INVITED or MeshRights.REVOKED)) == MeshRights.RELAY &&
                (guest.id == self || x.reached() != null)
        if (!isRelay(n)) return false
        if (guest.id == self) return true
        var rankBefore = 0
        for (x in nodes.values) {
            if (isRelay(x)) {
                val cmpRank = x.cert.rank.compareTo(n.cert.rank)
                val cmp = if (cmpRank != 0) cmpRank else x.id.compareTo(n.id)
                if (cmp < 0) rankBefore += 1
            }
        }
        return rankBefore < GUEST_RELAYS
    }

    fun deal(a: MeshID, b: MeshID): Boolean {
        val x = nodes[a] ?: return false
        val y = nodes[b] ?: return false
        return deal(x, y)
    }

    private fun whole(n: InternalNode?): Boolean =
        n != null && !n.isGuest && (n.cert.can and MeshRights.REVOKED) == 0 && !ended(n.id, clockMs)

    private fun member(): Boolean = door == null && whole(nodes[self])

    internal fun shown(to: MeshID): (MeshEntry) -> Boolean {
        val me = nodes[self]
        if (me != null && (!whole(me) || late(clockMs))) {
            val nb = near[to]
            return { e ->
                if (me.isIn && e.of == self && (e.by == MeshID.OF_RECORD || e.by == self || e.by == me.cert.by)) {
                    true
                } else {
                    nb?.shows?.get(e) == true
                }
            }
        }
        val g = nodes[to]
        if (g == null || whole(g)) return { true }

        val with = HashMap<MeshID, Boolean>()
        fun addChain(id: MeshID, says: Boolean) {
            val n = nodes[id] ?: return
            val seen = with.containsKey(id)
            with[id] = (with[id] == true) || says
            if (!seen) {
                for (by in n.by.keys) addChain(by, false)
            }
        }
        addChain(g.id, true)
        val overInv = ended(g.id, clockMs)
        for ((id, n) in nodes) {
            val cameByInv = n.by.containsKey(g.id)
            val include = (cameByInv && (!overInv || (n.cert.can and MeshRights.REVOKED) != 0)) ||
                (g.isGuest && !overInv && n.isIn && (n.cert.can and (MeshRights.INVITED or MeshRights.REVOKED)) == 0 && n !== g && deal(g, n))
            if (include) addChain(id, true)
        }
        return { e ->
            val says = with[e.of]
            says != null && (says || e.by != MeshID.OF_RECORD)
        }
    }

    fun digestFor(to: MeshID): MeshDigest {
        if (whole(nodes[self]) && whole(nodes[to]) && !late(clockMs)) {
            return sum
        }
        return computeDigest(shown(to))
    }

    // ---- Inside IPv4 Synthesis & Authorization (`inside.go`) ----

    private fun where(): InsideTable {
        places?.let { return it }
        val active = nodes.values
            .filter { it.isIn && (it.cert.can and (MeshRights.REVOKED or MeshRights.INVITED)) == 0 }
            .sortedWith(compareBy<InternalNode>({ it.cert.rank }, { it.id }))
        val of = HashMap<MeshID, MeshAddr>(active.size * 2)
        val isOf = HashMap<MeshAddr, MeshID>(active.size * 2)
        for (n in active) {
            for (tryIdx in 0 until 255) {
                val (addr, good) = addressOf(n.cert.key, tryIdx)
                if (good && !isOf.containsKey(addr) && (takenHook?.invoke(addr, n.id) != true)) {
                    of[n.id] = addr
                    isOf[addr] = n.id
                    break
                }
            }
        }
        return InsideTable(of, isOf).also { places = it }
    }

    fun inside(id: MeshID): MeshAddr? = where().of[id]

    /** Resolves an inside IP or `Behind` CIDR IP to `(nodeIds, isBehind)`. */
    fun at(addr: MeshAddr): Pair<List<MeshID>, Boolean> {
        where().isOf[addr]?.let { return listOf(it) to false }
        var bestBits = -1
        val ids = ArrayList<MeshID>()
        for (n in sortedNodes()) {
            if (!n.isIn || (n.cert.can and (MeshRights.REVOKED or MeshRights.INVITED)) != 0) continue
            for (p in n.cert.behind) {
                if (!p.contains(addr) || p.bits < bestBits) continue
                if (p.bits > bestBits) {
                    ids.clear()
                    bestBits = p.bits
                }
                ids.add(n.id)
            }
        }
        return ids to ids.isNotEmpty()
    }

    fun may(from: MeshID, kind: MeshKind, what: String): Boolean = checkMay(nodes[from], nodes[self], kind, what)
    fun has(of: MeshID, kind: MeshKind, what: String): Boolean = checkMay(nodes[self], nodes[of], kind, what)

    private fun checkMay(n: InternalNode?, of: InternalNode?, kind: MeshKind, what: String): Boolean {
        if (n == null || of == null || !n.isIn || !of.isIn) return false
        if (((n.cert.can or of.cert.can) and (MeshRights.REVOKED or MeshRights.INVITED)) != 0) return false
        if (of.isGuest) return false
        val can = n.cert.can
        return when (kind) {
            MeshKind.OUT_OF_IT -> (of.cert.can and MeshRights.EXIT) != 0 &&
                ((can and MeshRights.LEAVE) != 0 || n.cert.only.contains(MeshGrant(of.id, MeshCert.ANYWHERE)))
            MeshKind.ITS_KEEPER -> (can and MeshRights.MANAGE) != 0
            MeshKind.ITS_OWN, MeshKind.BEHIND_IT -> (can and MeshRights.OPEN) != 0 ||
                (what != MeshCert.ANYWHERE && n.cert.only.contains(MeshGrant(of.id, what)))
        }
    }

    // ---- Gossip State Sync (`map.go`) ----

    private fun changed(what: MeshEntry, nowMs: Long) {
        past.add(Change(sum, what))
        if (past.size > MAX_PAST) {
            past.subList(0, past.size - MAX_PAST).clear()
        }
        sum = computeDigest { true }
        for (nb in near.values) {
            nb.tries = 0
            differs(nb, nowMs + nb.rttMs())
        }
        enter(nowMs)
    }

    private fun differs(nb: Neighbour, atMs: Long) {
        if (nb.told && nb.have == digestFor(nb.link.to)) {
            nb.dueMs = 0L
            nb.tries = 0
        } else if (nb.told && (nb.dueMs == 0L || atMs < nb.dueMs)) {
            nb.dueMs = atMs
        }
    }

    fun up(id: MeshID, nowMs: Long = System.currentTimeMillis()) {
        if (id == self) return
        val prev = near[id]
        val nb = Neighbour(prev?.link ?: MeshLink(id))
        near[id] = nb
        weigh(nowMs)
    }

    fun down(id: MeshID, nowMs: Long = System.currentTimeMillis()) {
        if (near.remove(id) != null) {
            weigh(nowMs)
        }
    }

    fun measured(link: MeshLink, nowMs: Long = System.currentTimeMillis()) {
        val nb = near[link.to] ?: return
        nb.link = link
        weigh(nowMs)
    }

    fun setRuns(what: String, nowMs: Long = System.currentTimeMillis()) {
        runsStr = what
        weigh(nowMs)
    }

    fun setReached(at: List<MeshPlace>, nowMs: Long = System.currentTimeMillis()) {
        atPlaces = at.toList()
        weigh(nowMs)
    }

    fun setWants(ids: List<MeshID>, nowMs: Long = System.currentTimeMillis()) {
        wantsIds = ids.toList()
        weigh(nowMs)
    }

    fun have(from: MeshID, d: MeshDigest, nowMs: Long = System.currentTimeMillis()) {
        tick(nowMs)
        val nb = near[from] ?: return
        if (nb.told && nb.have == d) return
        val atMs = if (nb.told) nowMs + nb.rttMs() else nowMs
        nb.have = d
        nb.told = true
        nb.tries = 0
        differs(nb, atMs)
        enter(nowMs)
    }

    /** Processes length-prefixed packed `TypeMap` payload (`u16 len | msg...`). */
    fun hear(from: MeshID, packedMsgs: ByteArray, nowMs: Long = System.currentTimeMillis()): Boolean {
        val msgs = ArrayList<ByteArray>()
        var off = 0
        while (off + 2 <= packedMsgs.size) {
            val len = ((packedMsgs[off].toInt() and 0xFF) shl 8) or (packedMsgs[off + 1].toInt() and 0xFF)
            if (len == 0) break
            if (off + 2 + len > packedMsgs.size) break
            msgs.add(packedMsgs.copyOfRange(off + 2, off + 2 + len))
            off += 2 + len
        }
        return hearMessages(from, msgs, nowMs)
    }

    /** Processes unpacked message list directly from `LinkEvent.MapData.messages`. */
    fun hearMessages(from: MeshID, messages: List<ByteArray>, nowMs: Long = System.currentTimeMillis()): Boolean {
        tick(nowMs)
        val isOver = ended(from, nowMs)
        var changedAny = false
        for (msg in messages) {
            if (msg.isEmpty()) continue
            val kind = msg[0].toInt() and 0xFF
            if (kind == MeshCert.KIND_LIST) {
                hearList(from, msg.copyOfRange(1, msg.size))
                continue
            }
            if (isOver) continue
            val nb = near[from]
            if (nb != null && !member()) {
                about(msg)?.let { nb.shows[it] = true }
            }
            try {
                if (add(msg, nowMs)) changedAny = true
            } catch (_: Exception) {}
        }
        val nb = near[from]
        if (nb != null && !member()) {
            differs(nb, nowMs + nb.rttMs())
            enter(nowMs)
        }
        return changedAny
    }

    private fun about(msg: ByteArray): MeshEntry? {
        try {
            val c = MeshCert.parse(msg)
            return MeshEntry(c.key.id(), c.by)
        } catch (_: Exception) {}
        try {
            val r = MeshRecord.parse(msg)
            return MeshEntry(r.node, MeshID.OF_RECORD)
        } catch (_: Exception) {}
        return null
    }

    fun load(msgs: List<ByteArray>, nowMs: Long = System.currentTimeMillis()) {
        var more = true
        var round = 0
        while (more && round <= msgs.size) {
            more = false
            for (raw in msgs) {
                try {
                    if (add(raw, nowMs)) more = true
                } catch (_: Exception) {}
            }
            round += 1
        }
    }

    fun add(msg: ByteArray, nowMs: Long = System.currentTimeMillis()): Boolean {
        if (msg.isEmpty()) throw IllegalArgumentException("mesh: cut short")
        return when (msg[0].toInt() and 0xFF) {
            MeshCert.KIND_CERT -> addCert(msg, nowMs)
            MeshCert.KIND_RECORD -> addRecord(msg, nowMs)
            else -> false // forward compatibility
        }
    }

    private fun addCert(raw: ByteArray, nowMs: Long): Boolean {
        val c = MeshCert.parse(raw)
        val id = c.key.id()
        val s = MeshSaid.hashed(raw, c.serial)
        val signerKey = signerOf(c) ?: return false
        val existing = nodes[id]
        if (existing != null && !better(MeshEntry(id, c.by), s, existing.by[c.by]?.said ?: MeshSaid.EMPTY)) {
            return false
        }
        if (!net.signed(MeshCert.CERT_LABEL, raw, signerKey)) {
            throw IllegalArgumentException("mesh: a certificate for \"${c.name}\" that was not signed by who it says")
        }
        val tryMap = cloneMap()
        val tn = tryMap.nodes.getOrPut(id) { InternalNode(id) }
        tn.by[c.by] = Word(s, c)
        tryMap.settle()
        if (tn.by[c.by]?.said?.isSame(s) != true) {
            return false
        }
        nodes.clear()
        nodes.putAll(tryMap.nodes)
        places = null
        val iter = nodes.entries.iterator()
        while (iter.hasNext()) {
            val (nid, n) = iter.next()
            n.shared = null
            if (!n.isIn && !n.hint && nid != self && !near.containsKey(nid)) {
                iter.remove()
            }
        }
        val entry = MeshEntry(id, c.by)
        val me = nodes[self]
        for ((nid, nb) in near) {
            val peer = nodes[nid]
            when {
                peer == null -> nb.owes.add(entry)
                (peer.cert.can and MeshRights.REVOKED) != 0 || (me != null && !deal(me, peer)) -> {
                    nb.owes.addAll(entries(shown(nid)))
                }
            }
        }
        signedCount += 1
        changed(entry, nowMs)
        weigh(nowMs)
        return true
    }

    private fun addRecord(raw: ByteArray, nowMs: Long): Boolean {
        val r = MeshRecord.parse(raw)
        val n = nodes[r.node] ?: return false
        if (!n.isIn || (n.cert.can and (MeshRights.REVOKED or MeshRights.INVITED)) != 0) return false
        val s = MeshSaid.hashed(raw, r.version)
        if (!s.after(n.recRaw)) return false
        if (!net.signed(MeshCert.RECORD_LABEL, raw, n.cert.key.sign)) {
            throw IllegalArgumentException("mesh: a record its node did not sign")
        }
        n.rec = r
        n.recRaw = s
        changed(MeshEntry(r.node, MeshID.OF_RECORD), nowMs)
        if (r.node == self) {
            over = true
            weigh(nowMs)
        }
        return true
    }

    private fun hearList(from: MeshID, b: ByteArray) {
        val nb = near[from] ?: return
        if (b.size < 32 || (b.size - 32) % MeshEntry.LINE_LEN != 0) return
        fun readEntry(off: Int) = MeshEntry(
            MeshID(b.copyOfRange(off, off + 8)),
            MeshID(b.copyOfRange(off + 8, off + 16))
        )
        val lo = readEntry(0)
        val hi = readEntry(16)
        val has = HashMap<MeshEntry, MeshSaid>()
        var off = 32
        while (off + MeshEntry.LINE_LEN <= b.size) {
            val e = readEntry(off)
            val nVal = ((b[off + 16].toLong() and 0xFFL) shl 24) or
                ((b[off + 17].toLong() and 0xFFL) shl 16) or
                ((b[off + 18].toLong() and 0xFFL) shl 8) or
                (b[off + 19].toLong() and 0xFFL)
            val chk = ((b[off + 20].toLong() and 0xFFL) shl 24) or
                ((b[off + 21].toLong() and 0xFFL) shl 16) or
                ((b[off + 22].toLong() and 0xFFL) shl 8) or
                (b[off + 23].toLong() and 0xFFL)
            has[e] = MeshSaid(null, nVal, chk)
            off += MeshEntry.LINE_LEN
        }
        if (!member()) {
            nb.shows.entries.removeIf { (e, _) -> e >= lo && e <= hi }
            for (e in has.keys) nb.shows[e] = true
        }
        for (e in entries(shown(from))) {
            if (e >= lo && e <= hi && better(e, held(e), has[e] ?: MeshSaid.EMPTY)) {
                nb.owes.add(e)
            }
        }
    }

    private fun weigh(nowMs: Long) {
        val r = ownRecord()
        val me = nodes[self]
        val (sameTopo, sameFigs) = r.same(saidRec)
        sayAtMs = when {
            me == null || !me.isIn || (me.cert.can and MeshRights.REVOKED) != 0 || door != null -> 0L
            !spoke -> nowMs
            !sameTopo || over -> saidAtMs + SAY_WHO_MS
            !sameFigs -> saidAtMs + SAY_HOW_MS
            else -> 0L
        }
    }

    private fun ownRecord(): MeshRecord {
        val links = ArrayList<MeshLink>()
        for ((id, nb) in near) {
            val x = nodes[id]
            if (x != null && x.isIn && (x.cert.can and (MeshRights.INVITED or MeshRights.REVOKED)) == 0) {
                links.add(nb.link)
            }
        }
        links.sortBy { it.to }
        return MeshRecord(node = self, at = atPlaces, links = links, wants = wantsIds, runs = runsStr)
    }

    fun links(): List<MeshLink> = ownRecord().links

    private fun say(nowMs: Long) {
        val me = nodes[self] ?: return
        val nextRec = ownRecord().copy(version = me.recRaw.n + 1L)
        saidRec = nextRec
        spoke = true
        over = false
        saidAtMs = nowMs
        sayAtMs = 0L
        val raw = nextRec.sign(net, key)
        me.rec = MeshRecord.parse(raw)
        me.recRaw = MeshSaid.hashed(raw, nextRec.version)
        val e = MeshEntry(self, MeshID.OF_RECORD)
        changed(e, nowMs)
        for (nb in near.values) {
            if (nb.told) {
                nb.owes.add(e)
                nb.waitNext(nowMs)
            }
        }
    }

    fun nextMs(nowMs: Long): Long {
        var at = sayAtMs
        for (nb in near.values) {
            if (nb.owes.isNotEmpty()) return nowMs
            if (nb.dueMs > 0L && (at == 0L || nb.dueMs < at)) at = nb.dueMs
        }
        for ((id, n) in nodes) {
            if ((n.cert.can and MeshRights.INVITED) != 0 && !ended(id, nowMs)) {
                val end = n.cert.untilMs() + 1000L
                if (at == 0L || end < at) at = end
            }
        }
        return at
    }

    fun goodInvitationsCount(nowMs: Long): Int =
        nodes.count { (id, n) -> (n.cert.can and MeshRights.INVITED) != 0 && !ended(id, nowMs) }

    fun due(nowMs: Long = System.currentTimeMillis(), roomTo: (MeshID) -> Int = { 1100 }): List<MeshOut> {
        tick(nowMs)
        tidy(nowMs)
        if (sayAtMs > 0L && nowMs >= sayAtMs) {
            say(nowMs)
        }
        val out = ArrayList<MeshOut>()
        for ((id, nb) in near) {
            if ((nb.dueMs == 0L || nb.dueMs > nowMs) && nb.owes.isEmpty()) continue
            val room = maxOf(64, roomTo(id))
            val curMsgs = ArrayList<ByteArray>()
            val curPacked = ByteArrayOutputStream()

            fun flushBatch() {
                if (curMsgs.isNotEmpty()) {
                    out.add(MeshOut(id, curMsgs.toList(), curPacked.toByteArray()))
                    curMsgs.clear()
                    curPacked.reset()
                }
            }

            fun putMsg(msg: ByteArray) {
                if (curMsgs.isNotEmpty() && curPacked.size() + 2 + msg.size > room) {
                    flushBatch()
                }
                curMsgs.add(msg)
                writeBE16(curPacked, msg.size)
                curPacked.write(msg)
            }

            val vis = shown(id)
            if (nb.dueMs > 0L && nowMs >= nb.dueMs) {
                val pastIdx = past.indexOfFirst { it.was == nb.have }
                if (pastIdx >= 0) {
                    for (i in pastIdx until past.size) nb.owes.add(past[i].what)
                } else {
                    for (listMsg in buildRangeLists(room - 2, vis)) {
                        putMsg(listMsg)
                    }
                }
                nb.waitNext(nowMs)
            }
            nb.owes.retainAll(vis)
            for (raw in orderedMessages(nb.owes)) {
                putMsg(raw)
            }
            nb.owes.clear()
            flushBatch()
        }
        return out
    }

    private fun orderedMessages(of: Collection<MeshEntry>): List<ByteArray> {
        val valid = of.filter { held(it).raw != null }.sortedWith(
            compareBy<MeshEntry>(
                { if (it.by == MeshID.OF_RECORD) 1 else 0 },
                { nodes[it.of]?.cert?.rank ?: Long.MAX_VALUE },
                { it }
            )
        )
        return valid.mapNotNull { held(it).raw }
    }

    fun allMessages(): List<ByteArray> = orderedMessages(entries { true })

    private fun buildRangeLists(room: Int, shown: (MeshEntry) -> Boolean): List<ByteArray> {
        var remaining = entries(shown)
        val most = maxOf((room - 1 - 32) / MeshEntry.LINE_LEN, 2)
        val out = ArrayList<ByteArray>()
        var lo = MeshEntry.MIN
        while (true) {
            val n = minOf(remaining.size, most)
            val hi = if (n < remaining.size) remaining[n - 1] else MeshEntry.MAX
            val buf = ByteArrayOutputStream(1 + 32 + n * MeshEntry.LINE_LEN)
            buf.write(MeshCert.KIND_LIST)
            for (bound in listOf(lo, hi)) {
                buf.write(bound.of.bytes)
                buf.write(bound.by.bytes)
            }
            for (i in 0 until n) {
                appendLine(buf, remaining[i])
            }
            out.add(buf.toByteArray())
            if (n == remaining.size) return out
            remaining = remaining.subList(n - 1, remaining.size)
            lo = hi
        }
    }

    // ---- Pairwise Keys, Queries & Status ----

    fun way(from: MeshID, to: MeshID): MeshLink? {
        val fwd = wordOf(from, to) ?: return null
        if (fwd.rttMicros == 0L) {
            val back = wordOf(to, from)
            if (back != null) return fwd.copy(rttMicros = back.rttMicros)
        }
        return fwd
    }

    private fun wordOf(from: MeshID, to: MeshID): MeshLink? =
        nodes[from]?.rec?.links?.firstOrNull { it.to == to }

    fun name(id: MeshID): String = nodes[id]?.cert?.name?.ifEmpty { id.toHex() } ?: id.toHex()

    fun shared(id: MeshID): ByteArray? {
        val n = nodes[id] ?: return null
        if ((n.cert.can and MeshRights.REVOKED) != 0) return null
        if (door == null) {
            val me = nodes[self] ?: return null
            if (!deal(me, n)) return null
        }
        return pairKey(n)
    }

    private fun pairKey(n: InternalNode): ByteArray? {
        n.shared?.let { return it }
        val k = door?.key ?: key
        return try {
            k.shared(net, n.id, n.cert.key.agree).also { n.shared = it }
        } catch (_: Exception) {
            null
        }
    }

    /** Revocation / tombstone PSK table (up to 100 entries within 60 days) matching Go `Map.Outs`. */
    fun outs(nowMs: Long = System.currentTimeMillis()): Map<MeshID, ByteArray> {
        if (door != null) return emptyMap()
        val me = nodes[self]
        val list = ArrayList<InternalNode>()
        for ((id, n) in nodes) {
            val elsewhere = n.isGuest && (n.cert.can and MeshRights.INVITED) == 0 && (me == null || !deal(me, n))
            val ageMs = nowMs - (n.cert.serial * 1000L)
            if (id != self && ((n.cert.can and MeshRights.REVOKED) != 0 || elsewhere || ended(id, nowMs)) && ageMs < OUT_FOR_MS) {
                list.add(n)
            }
        }
        list.sortWith(compareByDescending<InternalNode> { it.cert.serial }.thenBy { it.id })
        val out = LinkedHashMap<MeshID, ByteArray>()
        for (i in 0 until minOf(list.size, OUT_MOST)) {
            val n = list[i]
            pairKey(n)?.let { out[n.id] = it }
        }
        return out
    }

    fun late(nowMs: Long = System.currentTimeMillis()): Boolean {
        val d = door ?: return false
        val me = nodes[self]
        if (me == null || me.isIn) return false
        val inv = nodes[d.key.id()] ?: return false
        return inv.isIn && ((inv.cert.can and MeshRights.REVOKED) != 0 || nowMs > inv.cert.untilMs())
    }

    fun knows(id: MeshID): Boolean {
        val n = nodes[id] ?: return false
        val me = nodes[self] ?: return false
        return door == null &&
            (((n.cert.can and (MeshRights.INVITED or MeshRights.REVOKED)) or (me.cert.can and MeshRights.REVOKED)) == 0) &&
            deal(me, n)
    }

    fun node(id: MeshID): MeshNode {
        val n = nodes[id] ?: return MeshNode(id)
        return MeshNode(id, n.cert, n.rec, inside(id))
    }

    fun nodes(): List<MeshNode> = those { (it.cert.can and MeshRights.INVITED) == 0 }

    fun invitations(nowMs: Long = System.currentTimeMillis()): List<MeshNode> =
        those { (it.cert.can and (MeshRights.INVITED or MeshRights.REVOKED)) == MeshRights.INVITED && !ended(it.id, nowMs) }

    private fun those(pred: (InternalNode) -> Boolean): List<MeshNode> =
        nodes.values.filter(pred).map { node(it.id) }.sortedWith(compareBy<MeshNode>({ it.cert.name }, { it.id }))

    internal fun findNode(who: String): InternalNode? =
        sortedNodes().firstOrNull { n ->
            n.id.toHex() == who || (n.isIn && n.cert.name == who && (n.cert.can and (MeshRights.REVOKED or MeshRights.INVITED)) == 0)
        }

    companion object {
        const val MAX_PAST = 64
        const val SAY_WHO_MS = 1_000L
        const val SAY_HOW_MS = 30_000L
        const val RTT_UNKNOWN_MS = 200L
        const val LEAST_WAIT_MS = 50L
        const val MOST_WAIT_MS = 60_000L
        const val GUEST_RELAYS = 2
        const val INVITE_SECRET_LEN = 16
        const val INVITE_CALLS = 3
        const val OUT_FOR_MS = 60L * 24L * 3600L * 1000L
        const val OUT_MOST = 100

        const val ERR_NOBODY =
            "mesh: no machine of the network can be reached from outside, so a new one has nobody to call: say where the new one is reached, if it can be, or have one that can be reached say where (at)"

        /** Deterministic inside IPv4 formula matching Go `mesh/inside.go:addressOf`. */
        fun addressOf(pub: MeshPublic, tryIdx: Int): Pair<MeshAddr, Boolean> {
            val md = MessageDigest.getInstance("SHA-256")
            md.update("tsubasa node address 1|".toByteArray(Charsets.UTF_8))
            md.update(pub.sign)
            md.update((tryIdx and 0xFF).toByte())
            val h = md.digest()
            val a = byteArrayOf(10, h[0], h[1], h[2])
            val addr = MeshAddr.fromBytes(a)!!
            val b1 = a[1].toInt() and 0xFF
            val b3 = a[3].toInt() and 0xFF
            return addr to (b1 != 9 && b3 != 0 && b3 != 255)
        }

        internal fun secretOf(secret: ByteArray): MeshKey {
            val md = MessageDigest.getInstance("SHA-256")
            md.update("tsubasa invitation 1|".toByteArray(Charsets.UTF_8))
            md.update(secret)
            return MeshKey.fromSeed(md.digest())
        }

        /** Creates a map from certificates (exact parity with Go `mesh.New`). */
        fun create(net: MeshNetwork, key: MeshKey, vararg certs: ByteArray): MeshMap {
            val m = MeshMap(net, key)
            m.load(certs.toList(), 0L)
            val me = m.nodes[m.self]
            if (me == null || !me.isIn || (me.cert.can and MeshRights.INVITED) != 0) {
                throw IllegalArgumentException("mesh: no certificate that holds is this node's")
            }
            return m
        }

        /** Parses a `tsubasa-join:` or `tsubasa-share:` line into a bootstrap map (`mesh/invite.go:invited`). */
        fun invited(line: String, key: MeshKey): MeshMap {
            val prefix = if (MeshText.isShare(line)) MeshText.SHARE_LINE else MeshText.INVITE_LINE
            val b = MeshText.readLine(prefix, line)
            val r = WireReader(b)
            val ownerPub = r.take(32)
            val secret = r.take(INVITE_SECRET_LEN)
            val invRank = r.u32()
            if (r.bad) throw IllegalArgumentException("mesh: the invitation is cut short")
            val invKey = secretOf(secret)
            val m = MeshMap(MeshNetwork(ownerPub), key)
            m.door = Door(invKey, invRank)
            while (r.remaining > 0) {
                val nid = MeshID(r.take(8))
                val agree = r.take(32)
                val atList = if (r.remaining > 0 && r.peekByte() == 0) {
                    r.u8()
                    emptyList()
                } else {
                    val a = r.addr()
                    val port = r.u16()
                    listOf(MeshAddrPort(a, port))
                }
                if (r.bad) break
                val node = InternalNode(nid).apply {
                    hint = true
                    cert = MeshCert(key = MeshPublic(ByteArray(32), agree), name = nid.toHex(), at = atList)
                }
                val prev = m.nodes[nid]
                if (prev == null || prev.cert.at.isEmpty()) {
                    m.nodes[nid] = node
                }
            }
            if (r.bad) throw IllegalArgumentException("mesh: the invitation is cut short")
            return m
        }
    }
}
