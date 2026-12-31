// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.mesh

import kotlinx.serialization.Serializable

@Serializable
data class MeshGiven(val of: String, val what: String)

@Serializable
data class MeshMachineRef(val id: String, val name: String)

@Serializable
data class MeshAsk(
    val doAction: String,
    val who: String = "",
    val name: String = "",
    val can: String = "",
    val behind: List<String>? = null,
    val at: List<String>? = null,
    val only: List<MeshGiven>? = null,
    val stay: List<String> = emptyList(),
    val key: String = ""
)

@Serializable
data class MeshAnswer(
    val line: String = "",
    val with: List<MeshMachineRef> = emptyList()
)

/**
 * Executes a high-level user mutation (`invite`, `share`, `change`, `out`, `with`)
 * on a [MeshMap], matching Go `mesh/ask.go:Map.Do`.
 */
fun MeshMap.doAsk(ask: MeshAsk, nowMs: Long = System.currentTimeMillis()): MeshAnswer {
    val asOwner = if (ask.key.isNotBlank()) MeshText.parseOwner(ask.key) else null
    val can = if (ask.can.isNotBlank()) MeshRights.parse(ask.can) else 0
    val atList = ask.at?.map { raw ->
        MeshAddrPort.parse(raw) ?: throw IllegalArgumentException("mesh: invalid address:port \"$raw\"")
    }
    val onlyList = ask.only?.map { g ->
        val target = findNode(g.of) ?: throw IllegalArgumentException("mesh: the network has no machine \"${g.of}\"")
        MeshGrant(target.id, g.what)
    }

    when (ask.doAction) {
        "invite" -> {
            val effCan = if (can == 0) MeshRights.SERVES else can
            val line = invite(effCan, onlyList.orEmpty(), atList.orEmpty(), asOwner, nowMs)
            return MeshAnswer(line = line)
        }
        "share" -> {
            val line = invite(0, onlyList.orEmpty(), emptyList(), asOwner, nowMs)
            return MeshAnswer(line = line)
        }
    }

    val target = findNode(ask.who) ?: throw IllegalArgumentException("mesh: the network has no machine \"${ask.who}\"")
    when (ask.doAction) {
        "change" -> {
            var c = target.cert
            if (ask.can.isNotBlank()) c = c.copy(can = can)
            if (ask.name.isNotBlank() && ask.name != c.name) {
                if (findNode(ask.name) != null) {
                    throw IllegalArgumentException("mesh: another machine of the network has this name")
                }
                c = c.copy(name = ask.name)
            }
            if (ask.behind != null) {
                val prefixes = ask.behind.map { raw ->
                    MeshPrefix.parse(raw) ?: throw IllegalArgumentException("mesh: invalid prefix \"$raw\"")
                }
                c = c.copy(behind = prefixes)
            }
            if (atList != null) c = c.copy(at = atList)
            if (onlyList != null) {
                c = c.copy(only = onlyList)
                validateGives(c, asOwner)
            }
            change(c, asOwner, nowMs)
            return MeshAnswer()
        }
        "out", "with" -> {
            val stayIds = ArrayList<MeshID>()
            val going = ArrayList<MeshMachineRef>()
            for (x in withOut(target.id)) {
                if (ask.stay.contains(x.id.toHex()) || ask.stay.contains(x.cert.name)) {
                    stayIds.add(x.id)
                } else {
                    going.add(MeshMachineRef(x.id.toHex(), x.cert.name))
                }
            }
            if (ask.doAction == "with") return MeshAnswer(with = going)
            putOut(target.id, stayIds, asOwner, nowMs)
            return MeshAnswer(with = going)
        }
        else -> throw IllegalArgumentException("mesh: invite, share, change, out or with")
    }
}
