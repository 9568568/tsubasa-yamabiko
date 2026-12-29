package com.theslugger.yamabiko.data

import android.content.Context
import com.theslugger.tsubasa.crypto.Argon2id
import com.theslugger.tsubasa.routing.SplitRules
import com.theslugger.yamabiko.model.AppConfig
import com.theslugger.yamabiko.model.AppearancePreference
import com.theslugger.yamabiko.model.NodeConfig
import com.theslugger.yamabiko.model.RoutingPolicy
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.util.concurrent.ConcurrentHashMap

@Serializable
private data class CachedRulePack(
    val version: String,
    val updatedAtMs: Long,
    val packedBase64: String
)

data class RuleStatusInfo(
    val version: String = SplitRules.ruleVersion,
    val cidrCount: Int = SplitRules.cidrCount,
    val updating: Boolean = false
)

/**
 * Local JSON configuration store (`filesDir/config.json`) compatible with Yamabiko iOS & macOS,
 * plus 7-day auto-refreshable rule pack cache (`filesDir/rules-cache.json`) and PSK cache.
 */
class NodeStore(context: Context) {
    companion object {
        private const val AUTO_UPDATE_INTERVAL_MS = 7L * 24L * 3600L * 1000L
    }

    private val json = Json {
        prettyPrint = true
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    private val configFile = File(context.filesDir, "config.json")
    private val ruleCacheFile = File(context.filesDir, "rules-cache.json")
    private val pskCache = ConcurrentHashMap<String, String>()

    private val _config = MutableStateFlow(loadOrInit())
    val config: StateFlow<AppConfig> = _config.asStateFlow()

    private val _ruleStatus = MutableStateFlow(RuleStatusInfo())
    val ruleStatus: StateFlow<RuleStatusInfo> = _ruleStatus.asStateFlow()

    init {
        loadCachedRulePack()
        SplitRules.setCustomRules(
            _config.value.customRules,
            legacyDirect = _config.value.customDirectDomains,
            legacyProxy = _config.value.customProxyDomains
        )
    }

    private fun loadCachedRulePack() {
        try {
            if (!ruleCacheFile.exists()) return
            val cached = json.decodeFromString<CachedRulePack>(ruleCacheFile.readText(Charsets.UTF_8))
            val applied = SplitRules.applyPackedBase64(cached.packedBase64, cached.version)
            if (applied != null) {
                _ruleStatus.value = RuleStatusInfo(version = SplitRules.ruleVersion, cidrCount = applied, updating = false)
            }
        } catch (_: Exception) {}
    }

    fun shouldAutoRefreshRules(): Boolean {
        return try {
            if (!ruleCacheFile.exists()) return true
            val cached = json.decodeFromString<CachedRulePack>(ruleCacheFile.readText(Charsets.UTF_8))
            (System.currentTimeMillis() - cached.updatedAtMs) >= AUTO_UPDATE_INTERVAL_MS
        } catch (_: Exception) {
            true
        }
    }

    suspend fun refreshRulesNow(): Result<Pair<String, Int>> {
        _ruleStatus.value = _ruleStatus.value.copy(updating = true)
        return try {
            val res = withContext(Dispatchers.IO) { SplitRules.refreshFromRemoteBlocking() }
            val pack = CachedRulePack(res.version, System.currentTimeMillis(), res.packedBase64)
            withContext(Dispatchers.IO) {
                try {
                    val tmp = File(ruleCacheFile.parentFile, "rules-cache.json.tmp")
                    tmp.writeText(json.encodeToString(pack), Charsets.UTF_8)
                    if (!tmp.renameTo(ruleCacheFile)) {
                        ruleCacheFile.writeText(json.encodeToString(pack), Charsets.UTF_8)
                        tmp.delete()
                    }
                } catch (_: Exception) {}
            }
            _ruleStatus.value = RuleStatusInfo(version = res.version, cidrCount = res.count, updating = false)
            Result.success(res.version to res.count)
        } catch (e: Exception) {
            _ruleStatus.value = _ruleStatus.value.copy(updating = false)
            Result.failure(e)
        }
    }

    private fun loadOrInit(): AppConfig {
        if (configFile.exists()) {
            try {
                val parsed = json.decodeFromString<AppConfig>(configFile.readText(Charsets.UTF_8))
                val fixed = if (parsed.deviceTunAddr.isBlank()) {
                    parsed.copy(deviceTunAddr = AppConfig.generateDeviceTunAddr())
                } else parsed
                return fixed
            } catch (_: Exception) {}
        }
        val initial = AppConfig()
        persist(initial)
        return initial
    }

    fun reload() {
        _config.value = loadOrInit()
    }

    private fun persist(cfg: AppConfig) {
        try {
            val tmp = File(configFile.parentFile, "config.json.tmp")
            tmp.writeText(json.encodeToString(cfg), Charsets.UTF_8)
            if (!tmp.renameTo(configFile)) {
                configFile.writeText(json.encodeToString(cfg), Charsets.UTF_8)
                tmp.delete()
            }
        } catch (_: Exception) {}
    }

    private fun update(transform: (AppConfig) -> AppConfig) {
        val next = transform(_config.value)
        _config.value = next
        persist(next)
    }

    fun upsertNode(node: NodeConfig, selectAsActive: Boolean = true) {
        update { cfg ->
            val list = cfg.nodes.toMutableList()
            val idx = list.indexOfFirst { it.id == node.id }
            if (idx >= 0) list[idx] = node else list.add(node)
            val newActive = if (selectAsActive || cfg.activeID.isEmpty()) node.id else cfg.activeID
            cfg.copy(nodes = list, activeID = newActive)
        }
    }

    fun upsertNodes(nodes: List<NodeConfig>, selectFirstAsActive: Boolean = true) {
        if (nodes.isEmpty()) return
        update { cfg ->
            val list = cfg.nodes.toMutableList()
            for (node in nodes) {
                val idx = list.indexOfFirst { it.id == node.id }
                if (idx >= 0) list[idx] = node else list.add(node)
            }
            val newActive = if (selectFirstAsActive || cfg.activeID.isEmpty()) nodes.first().id else cfg.activeID
            cfg.copy(nodes = list, activeID = newActive)
        }
    }

    fun deleteNode(id: String) {
        update { cfg ->
            val list = cfg.nodes.filterNot { it.id == id }
            val newActive = if (cfg.activeID == id) list.firstOrNull()?.id.orEmpty() else cfg.activeID
            cfg.copy(nodes = list, activeID = newActive)
        }
    }

    fun selectNode(id: String) {
        update { cfg ->
            if (cfg.nodes.any { it.id == id }) cfg.copy(activeID = id) else cfg
        }
    }

    fun setRoutingPolicy(policy: RoutingPolicy) {
        update { cfg -> cfg.copy(routingPolicy = policy) }
    }

    fun setAppRoutingMode(mode: com.theslugger.yamabiko.model.AppRoutingMode) {
        update { cfg -> cfg.copy(appRoutingMode = mode) }
    }

    fun setProxyCommonApps(enabled: Boolean) {
        update { cfg -> cfg.copy(proxyCommonApps = enabled) }
    }

    fun setAppProxied(pkg: String, proxied: Boolean) {
        update { cfg ->
            val isPreset = CommonProxyApps.packages.contains(pkg)
            val custom = cfg.customProxyApps.toMutableSet()
            val excluded = cfg.excludedProxyApps.toMutableSet()
            if (isPreset && cfg.proxyCommonApps) {
                if (proxied) {
                    excluded.remove(pkg)
                } else {
                    excluded.add(pkg)
                    custom.remove(pkg)
                }
            } else {
                if (proxied) {
                    custom.add(pkg)
                    excluded.remove(pkg)
                } else {
                    custom.remove(pkg)
                }
            }
            cfg.copy(
                customProxyApps = custom.sorted(),
                excludedProxyApps = excluded.sorted()
            )
        }
    }

    fun resetAppSelectionToPreset() {
        update { cfg ->
            when (cfg.appRoutingMode) {
                com.theslugger.yamabiko.model.AppRoutingMode.PROXY_SELECTED -> cfg.copy(
                    proxyCommonApps = true,
                    customProxyApps = emptyList(),
                    excludedProxyApps = emptyList()
                )
                com.theslugger.yamabiko.model.AppRoutingMode.BYPASS_SELECTED -> cfg.copy(
                    bypassCommonApps = true,
                    customBypassApps = emptyList(),
                    excludedCommonApps = emptyList()
                )
            }
        }
    }

    fun clearAppSelection() {
        update { cfg ->
            when (cfg.appRoutingMode) {
                com.theslugger.yamabiko.model.AppRoutingMode.PROXY_SELECTED -> cfg.copy(
                    proxyCommonApps = false,
                    customProxyApps = emptyList(),
                    excludedProxyApps = emptyList()
                )
                com.theslugger.yamabiko.model.AppRoutingMode.BYPASS_SELECTED -> cfg.copy(
                    bypassCommonApps = false,
                    customBypassApps = emptyList(),
                    excludedCommonApps = emptyList()
                )
            }
        }
    }

    fun setBypassCommonApps(enabled: Boolean) {
        update { cfg -> cfg.copy(bypassCommonApps = enabled) }
    }

    fun setAllowHTTP3(enabled: Boolean) {
        update { cfg -> cfg.copy(allowHTTP3 = enabled) }
    }

    fun setStrictPrivacyDNS(enabled: Boolean) {
        update { cfg -> cfg.copy(strictPrivacyDNS = enabled) }
    }

    fun setCustomDomains(direct: List<String>, proxy: List<String>) {
        val normDirect = SplitRules.parseDomainRuleList(direct.joinToString("\n"))
        val normProxy = SplitRules.parseDomainRuleList(proxy.joinToString("\n"))
        SplitRules.setCustomRules(
            _config.value.customRules,
            legacyDirect = normDirect,
            legacyProxy = normProxy
        )
        update { cfg ->
            cfg.copy(
                customDirectDomains = normDirect,
                customProxyDomains = normProxy
            )
        }
    }

    fun setCustomRules(rules: List<String>) {
        val norm = SplitRules.parseRulesText(rules.joinToString("\n")).first
        SplitRules.setCustomRules(norm, legacyDirect = emptyList(), legacyProxy = emptyList())
        update { cfg ->
            cfg.copy(
                customRules = norm,
                customDirectDomains = emptyList(),
                customProxyDomains = emptyList()
            )
        }
    }

    fun setAppBypassed(pkg: String, bypassed: Boolean) {
        update { cfg ->
            val isPreset = CommonBypassApps.packages.contains(pkg)
            val custom = cfg.customBypassApps.toMutableSet()
            val excluded = cfg.excludedCommonApps.toMutableSet()
            if (isPreset && cfg.bypassCommonApps) {
                if (bypassed) {
                    excluded.remove(pkg)
                } else {
                    excluded.add(pkg)
                    custom.remove(pkg)
                }
            } else {
                if (bypassed) {
                    custom.add(pkg)
                    excluded.remove(pkg)
                } else {
                    custom.remove(pkg)
                }
            }
            cfg.copy(
                customBypassApps = custom.sorted(),
                excludedCommonApps = excluded.sorted()
            )
        }
    }

    fun setThemeLine(lineIndex: Int) {
        update { cfg -> cfg.copy(look = cfg.look.copy(line = lineIndex)) }
    }

    fun setAppearance(pref: AppearancePreference) {
        update { cfg -> cfg.copy(look = cfg.look.copy(appearance = pref)) }
    }

    suspend fun deriveOrGetPskHex(password: String): String {
        pskCache[password]?.let { return it }
        val derived = withContext(Dispatchers.Default) {
            Argon2id.derivePSKHex(password)
        }
        pskCache[password] = derived
        return derived
    }
}
