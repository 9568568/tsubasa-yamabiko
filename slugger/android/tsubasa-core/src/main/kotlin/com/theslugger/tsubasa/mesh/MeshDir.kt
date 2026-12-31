// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.mesh

import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Atomic disk store for a single mesh network directory (`key`, `network`, `map`, `table`),
 * exact on-disk layout parity with Go `mesh/dir.go`.
 */
class MeshDir(val root: File) {
    private fun file(name: String): File = File(root, name)

    fun isIn(): Boolean = file("network").exists()

    fun key(): MeshKey {
        val f = file("key")
        if (!f.exists()) {
            val k = MeshKey.generate()
            writeAtomic("key", MeshText.encodeBase64Url(k.seed()) + "\n")
            return k
        }
        val raw = f.readText(Charsets.UTF_8).trim()
        return MeshKey.fromSeed(MeshText.decodeBase64Url(raw))
    }

    /** Creates a new network with this machine as rank-1 founder; returns one-time [MeshOwner]. */
    fun found(name: String, can: Int = MeshRights.OWN, nowMs: Long = System.currentTimeMillis()): MeshOwner {
        if (isIn()) throw IllegalStateException("mesh: this machine has a network already, in ${root.path}")
        val cleanName = MeshCert.sanitizeName(name)
        val k = key()
        val owner = MeshOwner.generate()
        val certRaw = owner.sign(
            MeshCert(
                rank = 1L,
                serial = maxOf(0L, nowMs / 1000L),
                can = can,
                key = k.public,
                name = cleanName
            )
        )
        writeAtomic("map", MeshText.encodeBase64Url(certRaw) + "\n")
        writeAtomic("network", owner.net().toString() + "\n")
        return owner
    }

    /** Stages joining an existing network via `tsubasa-join:` or `tsubasa-share:` line (or CLI wrapper). */
    fun join(invitation: String, name: String) {
        if (isIn()) throw IllegalStateException("mesh: this machine has a network already, in ${root.path}")
        val token = MeshText.extractJoinOrShare(invitation)
        val cleanName = if (name.isBlank()) "android" else name.trim()
        if (!MeshCert.goodName(cleanName)) {
            throw IllegalArgumentException("mesh: \"$cleanName\" is no name for a machine: a to z, 0 to 9 and -, 63 at most")
        }
        val k = key()
        MeshMap.invited(token, k) // validate before writing
        file("map").delete()
        writeAtomic("network", "$token $cleanName\n")
    }

    /** Opens persisted map or returns `null` if not in a network. */
    fun open(nowMs: Long = System.currentTimeMillis()): MeshMap? {
        val netFile = file("network")
        if (!netFile.exists()) return null
        val text = netFile.readText(Charsets.UTF_8).trim()
        if (text.isEmpty()) return null
        val k = key()
        val sp = text.indexOf(' ')
        val first = if (sp >= 0) text.substring(0, sp) else text
        val joinName = if (sp >= 0) text.substring(sp + 1).trim() else "android"
        val map = if (MeshText.isJoinOrShare(first)) {
            MeshMap.invited(first, k)
        } else {
            MeshMap(MeshText.parseNetwork(first), k)
        }

        val mapFile = file("map")
        if (mapFile.exists()) {
            val kept = ArrayList<ByteArray>()
            for (line in mapFile.readLines(Charsets.UTF_8)) {
                val s = line.trim()
                if (s.isEmpty() || s.startsWith("#")) continue
                try {
                    kept.add(MeshText.decodeBase64Url(s))
                } catch (_: Exception) {}
            }
            map.load(kept, nowMs)
        }
        val me = map.nodes[map.self]
        when {
            me != null && me.isIn -> map.door = null
            map.door != null -> map.arrive(joinName.ifEmpty { "android" }, nowMs)
            me == null -> return null
        }
        return map
    }

    fun keep(map: MeshMap) {
        val sb = StringBuilder()
        for (raw in map.allMessages()) {
            sb.append(MeshText.encodeBase64Url(raw)).append('\n')
        }
        writeAtomic("map", sb.toString())
        if (map.door == null) {
            writeAtomic("network", map.net.toString() + "\n")
        }
    }

    fun readTable(): List<MeshAddrPort> {
        val f = file("table")
        if (!f.exists()) return emptyList()
        val out = ArrayList<MeshAddrPort>()
        for (line in f.readLines(Charsets.UTF_8)) {
            val s = line.trim()
            if (s.isEmpty() || s.startsWith("#")) continue
            MeshAddrPort.parse(s)?.let { out.add(it) }
        }
        return out
    }

    fun keepTable(addrs: List<MeshAddrPort>) {
        val sb = StringBuilder()
        for (a in addrs) sb.append(a.toString()).append('\n')
        writeAtomic("table", sb.toString())
    }

    /** Leaves the network cleanly by archiving directory to `mesh.left-YYYYMMDD-HHMMSS`. */
    fun leaveAndArchive(): File? {
        if (!root.exists()) return null
        val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
        val archived = File(root.parentFile, "${root.name}.left-$stamp")
        if (root.renameTo(archived)) return archived
        root.deleteRecursively()
        return null
    }

    private fun writeAtomic(name: String, content: String) {
        if (!root.exists()) root.mkdirs()
        val tmp = File(root, "$name.tmp.${System.nanoTime()}")
        try {
            tmp.writeText(content, Charsets.UTF_8)
            val target = file(name)
            if (!tmp.renameTo(target)) {
                target.writeText(content, Charsets.UTF_8)
                tmp.delete()
            }
        } catch (e: Exception) {
            tmp.delete()
            throw e
        }
    }
}
