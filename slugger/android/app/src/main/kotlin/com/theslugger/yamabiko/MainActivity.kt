package com.theslugger.yamabiko

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.theslugger.tsubasa.mesh.runtime.MeshExitSpec
import com.theslugger.tsubasa.transport.NodeProbeResult
import com.theslugger.tsubasa.transport.NodeProber
import com.theslugger.yamabiko.data.AppListPermissionHelper
import com.theslugger.yamabiko.data.AppUpdater
import com.theslugger.yamabiko.data.AppListPermissionStatus
import com.theslugger.yamabiko.data.CommonBypassApps
import com.theslugger.yamabiko.data.CommonProxyApps
import com.theslugger.yamabiko.data.RootHelper
import com.theslugger.yamabiko.model.AppRoutingMode
import com.theslugger.yamabiko.model.AppearancePreference
import com.theslugger.yamabiko.model.NodeConfig
import com.theslugger.yamabiko.model.RoutingPolicy
import com.theslugger.yamabiko.model.ShinkansenLine
import com.theslugger.yamabiko.ui.YamabikoRoot
import com.theslugger.yamabiko.ui.theme.YamabikoTheme
import com.theslugger.yamabiko.vpn.TunnelRuntime
import com.theslugger.yamabiko.vpn.VpnState
import com.theslugger.yamabiko.vpn.YamabikoVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    private val app by lazy { application as YamabikoApp }
    private var pendingConnectAfterConsent = false
    private var pendingMeshConnectAfterConsent = false
    private var pendingMeshExitSpec: MeshExitSpec? = null
    private val toastMessage = MutableStateFlow<String?>(null)
    private val pendingImportNode = MutableStateFlow<NodeConfig?>(null)
    private val pendingJoinLine = MutableStateFlow<String?>(null)
    private val nodeProbeResults = MutableStateFlow<Map<String, NodeProbeResult>>(emptyMap())
    private val probingNodes = MutableStateFlow(false)
    private val appListRefreshEpoch = MutableStateFlow(0)
    private val appListPermissionPromptVisible = MutableStateFlow(false)
    private var appListPromptForMeshSpec: MeshExitSpec? = null
    private var appListPromptIsMesh: Boolean = false

    private val appListPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        appListRefreshEpoch.value = appListRefreshEpoch.value + 1
        if (granted) {
            appListPermissionPromptVisible.value = false
            toastMessage.value = "已授予「读取应用列表」权限"
        } else {
            toastMessage.value = "系统未弹出或已拒绝授权，请点「前往系统设置」开启「读取应用列表」"
        }
    }

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            when {
                pendingMeshConnectAfterConsent -> {
                    pendingMeshConnectAfterConsent = false
                    launchMeshTunnel(pendingMeshExitSpec)
                }
                pendingConnectAfterConsent -> {
                    pendingConnectAfterConsent = false
                    launchActiveTunnel()
                }
            }
        } else {
            pendingConnectAfterConsent = false
            pendingMeshConnectAfterConsent = false
            TunnelRuntime.setError("未授予 Android VPN 权限")
        }
    }

    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* optional foreground notification */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // 启动时静默检查在线升级，有新版才提示
        lifecycleScope.launch {
            runCatching { AppUpdater.checkUpdate(this@MainActivity) }.getOrNull()?.let { info ->
                toastMessage.value = "发现新版本 v${info.versionCode}，去「设置 → 在线升级」下载安装"
            }
        }
        handleIncomingIntent(intent)
        requestNotificationPermissionIfNeeded()

        // Silent weekly auto-refresh of split rules in background (never blocks UI or tunnel).
        lifecycleScope.launch {
            if (app.store.shouldAutoRefreshRules()) {
                app.store.refreshRulesNow()
            }
        }

        setContent {
            val appConfig by app.store.config.collectAsState()
            val ruleStatus by app.store.ruleStatus.collectAsState()
            val runtime by TunnelRuntime.state.collectAsState()
            val toast by toastMessage.collectAsState()
            val pendingImport by pendingImportNode.collectAsState()
            val pendingJoin by pendingJoinLine.collectAsState()
            val probeResults by nodeProbeResults.collectAsState()
            val isProbingNodes by probingNodes.collectAsState()
            val appListEpoch by appListRefreshEpoch.collectAsState()
            val showAppListPrompt by appListPermissionPromptVisible.collectAsState()

            val darkTheme = when (appConfig.look.appearance) {
                AppearancePreference.SYSTEM -> isSystemInDarkTheme()
                AppearancePreference.LIGHT -> false
                AppearancePreference.DARK -> true
            }
            val line = ShinkansenLine.line(appConfig.look.line)

            LaunchedEffect(darkTheme) {
                enableEdgeToEdge(
                    statusBarStyle = if (darkTheme) {
                        SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
                    } else {
                        SystemBarStyle.light(android.graphics.Color.TRANSPARENT, android.graphics.Color.TRANSPARENT)
                    },
                    navigationBarStyle = if (darkTheme) {
                        SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
                    } else {
                        SystemBarStyle.light(android.graphics.Color.TRANSPARENT, android.graphics.Color.TRANSPARENT)
                    }
                )
            }

            YamabikoTheme(line = line, darkTheme = darkTheme) {
                YamabikoRoot(
                    appConfig = appConfig,
                    ruleStatus = ruleStatus,
                    runtime = runtime,
                    line = line,
                    darkTheme = darkTheme,
                    toastMessage = toast,
                    onConsumeToast = { toastMessage.value = null },
                    pendingImportNode = pendingImport,
                    onConfirmPendingImport = { node, selectAsActive ->
                        pendingImportNode.value = null
                        app.store.upsertNode(node, selectAsActive = selectAsActive)
                        val displayName = node.name.ifEmpty { node.server }
                        toastMessage.value = if (selectAsActive) {
                            "已导入并设为当前节点「$displayName」"
                        } else {
                            "已保存节点「$displayName」"
                        }
                    },
                    onDismissPendingImport = { pendingImportNode.value = null },
                    onToggleConnection = { toggleConnection() },
                    onRestartConnection = { restartConnection() },
                    onSelectNode = { id -> selectNode(id) },
                    onUpsertNode = { node ->
                        app.store.upsertNode(node, selectAsActive = true)
                        toastMessage.value = "已保存节点「${node.name.ifEmpty { node.server }}」"
                    },
                    onImportNodes = { nodes ->
                        app.store.upsertNodes(nodes, selectFirstAsActive = true)
                        toastMessage.value = if (nodes.size == 1) {
                            val n = nodes.first()
                            "已导入节点「${n.name.ifEmpty { n.server }}」"
                        } else {
                            "已批量导入 ${nodes.size} 个节点"
                        }
                    },
                    onDeleteNode = { id ->
                        val wasActive = app.store.config.value.activeID == id
                        app.store.deleteNode(id)
                        if (wasActive && runtime.vpnState != VpnState.DISCONNECTED) {
                            YamabikoVpnService.stop(this)
                        }
                    },
                    onSetRoutingPolicy = { policy -> setRoutingPolicy(policy) },
                    onSetStrictPrivacyDNS = { enabled -> setStrictPrivacyDNS(enabled) },
                    onSetCustomDomains = { direct, proxy -> setCustomDomains(direct, proxy) },
                    onSetCustomRules = { rules -> setCustomRules(rules) },
                    onSetAppRoutingMode = { mode -> setAppRoutingMode(mode) },
                    onSetCommonAppsEnabled = { enabled -> setCommonAppsEnabled(enabled) },
                    onSetAppSelected = { pkg, selected -> setAppSelected(pkg, selected) },
                    onResetAppSelectionToPreset = { app.store.resetAppSelectionToPreset() },
                    onClearAppSelection = { app.store.clearAppSelection() },
                    onApplyAppRoutingChanges = { applyAppRoutingChangesIfActive() },
                    appListRefreshEpoch = appListEpoch,
                    onRequestAppListPermission = { requestAppListPermission() },
                    onOpenAppPermissionSettings = { AppListPermissionHelper.openAppPermissionSettings(this) },
                    onManualRefreshAppList = { appListRefreshEpoch.value = appListRefreshEpoch.value + 1 },
                    showAppListPermissionPrompt = showAppListPrompt,
                    supportsOemAppListPermission = AppListPermissionHelper.supportsOemRuntimePermission(packageManager),
                    onDismissAppListPermissionPrompt = { appListPermissionPromptVisible.value = false },
                    onConnectWithoutWhitelistGuard = {
                        appListPermissionPromptVisible.value = false
                        if (appListPromptIsMesh) {
                            launchMeshTunnel(appListPromptForMeshSpec, ignoreWhitelistEmptyGuard = true)
                        } else {
                            launchActiveTunnel(ignoreWhitelistEmptyGuard = true)
                        }
                    },
                    onSetAllowHTTP3 = { enabled -> setAllowHTTP3(enabled) },
                    onProbeNodes = { probeAllNodes() },
                    nodeProbeResults = probeResults,
                    probingNodes = isProbingNodes,
                    onRefreshRules = { refreshRulesManual() },
                    onSetThemeLine = { idx -> app.store.setThemeLine(idx) },
                    onSetAppearance = { pref -> app.store.setAppearance(pref) },
                    onClearLogs = {
                        YamabikoVpnService.activeInstance?.clearEngineLogs()
                            ?: TunnelRuntime.clearLogsUi()
                    },
                    onRootGrantVpn = {
                        lifecycleScope.launch {
                            val ok = RootHelper.grantVpnConsentSilently(packageName)
                            toastMessage.value = if (ok) "已通过 Root 静默授予 VPN 权限" else "Root 授权失败"
                        }
                    },
                    pendingJoinLine = pendingJoin,
                    onConsumePendingJoinLine = { pendingJoinLine.value = null },
                    onCreateMeshNetwork = { name ->
                        runCatching {
                            val ownerKey = app.mesh.createNetwork(name)
                            app.mesh.start()
                            ownerKey
                        }
                    },
                    onJoinMeshLine = { line, name ->
                        runCatching {
                            app.mesh.join(line, name)
                            app.mesh.start()
                        }
                    },
                    onLeaveMeshNetwork = { shareId ->
                        app.mesh.leave(shareId)
                        if (shareId == null && runtime.meshOnlyVpn && isTunnelActive()) {
                            YamabikoVpnService.stop(this)
                        }
                    },
                    onDoMeshAsk = { ask -> runCatching { app.mesh.doAsk(ask) } },
                    onSelectMeshExit = { spec, connectNow ->
                        app.mesh.setActiveExit(spec)
                        if (connectNow) {
                            connectMeshWithConsentCheck(spec)
                        }
                    },
                    onSetMeshFindEnabled = { enabled ->
                        app.mesh.setFindEnabled(enabled)
                        toastMessage.value = if (enabled) "已启用只读 DHT 寻址" else "已关闭 DHT 寻址"
                    },
                    meshHttpClientProvider = { app.mesh.httpClient() },
                    onShowMessage = { msg -> toastMessage.value = msg }
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingIntent(intent)
    }

    override fun onStart() {
        super.onStart()
        YamabikoVpnService.setUiForeground(true)
    }

    override fun onStop() {
        YamabikoVpnService.setUiForeground(false)
        super.onStop()
    }

    override fun onResume() {
        super.onResume()
        app.store.reload()
        appListRefreshEpoch.value = appListRefreshEpoch.value + 1
    }

    private fun requestAppListPermission() {
        if (AppListPermissionHelper.supportsOemRuntimePermission(packageManager)) {
            appListPermissionLauncher.launch(AppListPermissionHelper.OEM_GET_INSTALLED_APPS)
        } else {
            toastMessage.value = "请在「权限管理」中允许「读取应用列表」"
            AppListPermissionHelper.openAppPermissionSettings(this)
        }
    }

    private fun handleIncomingIntent(intent: Intent?) {
        val data = intent?.data ?: return
        val scheme = data.scheme?.lowercase() ?: return
        if (scheme == "tsubasa-join" || scheme == "tsubasa-share") {
            intent.data = null
            pendingJoinLine.value = data.toString()
            return
        }
        if (scheme != "tsubasa") return
        // Consume intent data so activity recreation does not re-trigger the prompt.
        intent.data = null
        try {
            val node = NodeConfig.parseImport(data.toString())
            pendingImportNode.value = node
        } catch (e: Exception) {
            toastMessage.value = "导入失败: ${e.message}"
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    private fun isTunnelActive(): Boolean {
        val st = TunnelRuntime.state.value.vpnState
        return st == VpnState.CONNECTED || st == VpnState.CONNECTING
    }

    private fun toggleConnection() {
        if (isTunnelActive()) {
            YamabikoVpnService.stop(this)
            return
        }
        connectWithConsentCheck()
    }

    /** 状态栏/通知栏重启：运行中按当前节点与策略重新连接。 */
    private fun restartConnection() {
        if (!isTunnelActive()) return
        toastMessage.value = "正在重启连接…"
        connectWithConsentCheck()
    }

    private fun selectNode(id: String) {
        val prevActive = app.store.config.value.activeID
        app.store.selectNode(id)
        val newName = app.store.config.value.activeNode?.name.orEmpty()
        if (prevActive != id && isTunnelActive()) {
            toastMessage.value = "正在切换到「$newName」…"
            connectWithConsentCheck()
        } else if (newName.isNotEmpty()) {
            toastMessage.value = "已切换到「$newName」"
        }
    }

    private fun setRoutingPolicy(policy: RoutingPolicy) {
        if (app.store.config.value.routingPolicy == policy) return
        app.store.setRoutingPolicy(policy)
        toastMessage.value = "已切换为${policy.title}"
        if (isTunnelActive()) {
            connectWithConsentCheck()
        }
    }

    private fun setAppRoutingMode(mode: AppRoutingMode) {
        if (app.store.config.value.appRoutingMode == mode) return
        app.store.setAppRoutingMode(mode)
        toastMessage.value = "应用分流已切换为「${mode.title}」"
        if (isTunnelActive() && app.store.config.value.routingPolicy == RoutingPolicy.RULE) {
            connectWithConsentCheck()
        }
    }

    private fun setCommonAppsEnabled(enabled: Boolean) {
        val mode = app.store.config.value.appRoutingMode
        when (mode) {
            AppRoutingMode.PROXY_SELECTED -> app.store.setProxyCommonApps(enabled)
            AppRoutingMode.BYPASS_SELECTED -> app.store.setBypassCommonApps(enabled)
        }
        if (isTunnelActive() && app.store.config.value.routingPolicy == RoutingPolicy.RULE) {
            toastMessage.value = if (mode == AppRoutingMode.PROXY_SELECTED) {
                "正在应用代理应用规则…"
            } else {
                "正在应用直连应用规则…"
            }
            connectWithConsentCheck()
        }
    }

    private fun setAppSelected(pkg: String, selected: Boolean) {
        when (app.store.config.value.appRoutingMode) {
            AppRoutingMode.PROXY_SELECTED -> app.store.setAppProxied(pkg, selected)
            AppRoutingMode.BYPASS_SELECTED -> app.store.setAppBypassed(pkg, selected)
        }
    }

    private fun applyAppRoutingChangesIfActive() {
        if (isTunnelActive() && app.store.config.value.routingPolicy == RoutingPolicy.RULE) {
            toastMessage.value = "正在应用新的应用分流规则…"
            connectWithConsentCheck()
        }
    }

    private fun hasAnyInstalledPackage(packages: List<String>): Boolean {
        val pm = packageManager
        for (pkg in packages) {
            if (pkg == packageName || pkg.isBlank()) continue
            val installed = try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getApplicationInfo(pkg, 0)
                }
                true
            } catch (_: Exception) {
                false
            }
            if (installed) return true
        }
        return false
    }

    private fun setAllowHTTP3(enabled: Boolean) {
        if (app.store.config.value.allowHTTP3 == enabled) return
        app.store.setAllowHTTP3(enabled)
        toastMessage.value = if (enabled) "已允许 HTTP/3 (QUIC)" else "已禁用 HTTP/3（优先走 BBR 流）"
        if (isTunnelActive()) {
            connectWithConsentCheck()
        }
    }

    private fun setStrictPrivacyDNS(enabled: Boolean) {
        if (app.store.config.value.strictPrivacyDNS == enabled) return
        app.store.setStrictPrivacyDNS(enabled)
        toastMessage.value = if (enabled) "已开启严格隐私 DNS（未知域名直走隧道解析）" else "已关闭严格隐私 DNS（启用智能竞速分流）"
        if (isTunnelActive()) {
            connectWithConsentCheck()
        }
    }

    private fun setCustomDomains(direct: List<String>, proxy: List<String>) {
        app.store.setCustomDomains(direct, proxy)
        val cur = app.store.config.value
        toastMessage.value = "已保存自定义分流规则（直连 ${cur.customDirectDomains.size} / 代理 ${cur.customProxyDomains.size}）"
        if (isTunnelActive() && cur.routingPolicy == RoutingPolicy.RULE) {
            connectWithConsentCheck()
        }
    }

    private fun setCustomRules(rules: List<String>) {
        app.store.setCustomRules(rules)
        val cur = app.store.config.value
        toastMessage.value = "已保存 ${cur.customRules.size} 条自定义规则"
        if (isTunnelActive() && cur.routingPolicy == RoutingPolicy.RULE) {
            connectWithConsentCheck()
        }
    }

    private fun probeAllNodes() {
        if (probingNodes.value) return
        val nodes = app.store.config.value.nodes
        if (nodes.isEmpty()) return
        probingNodes.value = true
        lifecycleScope.launch {
            try {
                val sem = Semaphore(8)
                val results = withContext(Dispatchers.IO) {
                    nodes.map { node ->
                        async {
                            sem.withPermit {
                                val pskHex = app.store.deriveOrGetPskHex(node.password)
                                val res = NodeProber.probe(
                                    server = node.server,
                                    pskHex = pskHex,
                                    transport = node.transport,
                                    obfsEnabled = node.obfsEnabled,
                                    obfsPrefix = node.obfsPrefix,
                                    look = node.look,
                                    lookName = node.lookName,
                                    hello = node.hello,
                                    tcpSNI = node.tcpSNI,
                                    tcpInsecure = node.tcpInsecure,
                                    serverPorts = if (node.ports.isNotBlank()) runCatching { NodeConfig.parsePorts(node.ports) }.getOrDefault(emptyList()) else emptyList(),
                                    dnsResolver = YamabikoVpnService.activeInstance?.let { svc ->
                                        { host -> svc.resolveViaPhysicalNetwork(host) }
                                    },
                                    udpProtector = { sock -> YamabikoVpnService.activeInstance?.protect(sock) ?: true },
                                    tcpProtector = { sock -> YamabikoVpnService.activeInstance?.protect(sock) ?: true }
                                )
                                node.id to res
                            }
                        }
                    }.awaitAll().toMap()
                }
                nodeProbeResults.value = results
            } finally {
                probingNodes.value = false
            }
        }
    }

    private fun refreshRulesManual() {
        lifecycleScope.launch {
            val res = app.store.refreshRulesNow()
            res.onSuccess { (ver, count) ->
                toastMessage.value = "规则已更新至 $ver（$count 条）"
                if (isTunnelActive() && app.store.config.value.routingPolicy == RoutingPolicy.RULE) {
                    connectWithConsentCheck()
                }
            }.onFailure { err ->
                toastMessage.value = "规则更新失败：${err.message ?: "网络异常"}"
            }
        }
    }

    private fun connectWithConsentCheck() {
        val node = app.store.config.value.activeNode
        if (node == null) {
            toastMessage.value = "请先在「节点」中添加节点"
            return
        }
        val consent = VpnService.prepare(this)
        if (consent == null) {
            launchActiveTunnel()
            return
        }
        lifecycleScope.launch {
            if (RootHelper.isRootAvailable && RootHelper.grantVpnConsentSilently(packageName)) {
                if (VpnService.prepare(this@MainActivity) == null) {
                    launchActiveTunnel()
                    return@launch
                }
            }
            pendingConnectAfterConsent = true
            vpnConsentLauncher.launch(consent)
        }
    }

    private fun launchActiveTunnel(ignoreWhitelistEmptyGuard: Boolean = false) {
        val cfg = app.store.config.value
        val node = cfg.activeNode ?: return
        val appPkgs = cfg.effectiveAppPackages(CommonProxyApps.packages, CommonBypassApps.packages)
        if (!ignoreWhitelistEmptyGuard &&
            cfg.routingPolicy == RoutingPolicy.RULE &&
            cfg.appRoutingMode == AppRoutingMode.PROXY_SELECTED
        ) {
            if (appPkgs.isEmpty()) {
                toastMessage.value = "当前未勾选任何代理应用，请先在「设置 -> 管理代理应用」勾选至少一个应用"
                TunnelRuntime.onStateChanged(VpnState.DISCONNECTED)
                return
            }
            if (!hasAnyInstalledPackage(appPkgs)) {
                val permStatus = AppListPermissionHelper.loadInstalledAppsWithStatus(this).status
                if (permStatus != AppListPermissionStatus.GRANTED) {
                    appListPromptIsMesh = false
                    appListPromptForMeshSpec = null
                    appListPermissionPromptVisible.value = true
                } else {
                    toastMessage.value = "已选代理应用在本机均未安装，请先在「设置 -> 管理代理应用」勾选本机已安装应用"
                }
                TunnelRuntime.onStateChanged(VpnState.DISCONNECTED)
                return
            }
        }
        TunnelRuntime.onStateChanged(VpnState.CONNECTING)
        lifecycleScope.launch {
            try {
                val pskHex = app.store.deriveOrGetPskHex(node.password)
                YamabikoVpnService.start(
                    this@MainActivity,
                    node.toTunnelConfig(
                        pskHex = pskHex,
                        deviceTunAddr = cfg.deviceTunAddr,
                        routingPolicy = cfg.routingPolicy,
                        strictPrivacyDNS = cfg.strictPrivacyDNS,
                        allowHTTP3 = cfg.allowHTTP3,
                        customDirectDomains = cfg.customDirectDomains,
                        customProxyDomains = cfg.customProxyDomains,
                        customRules = cfg.customRules
                    ),
                    appPackages = appPkgs,
                    appRoutingMode = cfg.appRoutingMode.wireValue
                )
            } catch (e: Exception) {
                TunnelRuntime.onStateChanged(VpnState.DISCONNECTED, e.message ?: "密钥派生失败")
            }
        }
    }

    private fun connectMeshWithConsentCheck(spec: MeshExitSpec?) {
        pendingMeshExitSpec = spec
        val consent = VpnService.prepare(this)
        if (consent == null) {
            launchMeshTunnel(spec)
            return
        }
        lifecycleScope.launch {
            if (RootHelper.isRootAvailable && RootHelper.grantVpnConsentSilently(packageName)) {
                if (VpnService.prepare(this@MainActivity) == null) {
                    launchMeshTunnel(spec)
                    return@launch
                }
            }
            pendingMeshConnectAfterConsent = true
            vpnConsentLauncher.launch(consent)
        }
    }

    private fun launchMeshTunnel(spec: MeshExitSpec?, ignoreWhitelistEmptyGuard: Boolean = false) {
        val cfg = app.store.config.value
        val appPkgs = cfg.effectiveAppPackages(CommonProxyApps.packages, CommonBypassApps.packages)
        if (!ignoreWhitelistEmptyGuard &&
            spec != null &&
            cfg.routingPolicy == RoutingPolicy.RULE &&
            cfg.appRoutingMode == AppRoutingMode.PROXY_SELECTED
        ) {
            if (appPkgs.isEmpty()) {
                toastMessage.value = "当前未勾选任何代理应用，请先在「设置 -> 管理代理应用」勾选至少一个应用"
                TunnelRuntime.onStateChanged(VpnState.DISCONNECTED)
                return
            }
            if (!hasAnyInstalledPackage(appPkgs)) {
                val permStatus = AppListPermissionHelper.loadInstalledAppsWithStatus(this).status
                if (permStatus != AppListPermissionStatus.GRANTED) {
                    appListPromptIsMesh = true
                    appListPromptForMeshSpec = spec
                    appListPermissionPromptVisible.value = true
                } else {
                    toastMessage.value = "已选代理应用在本机均未安装，请先在「设置 -> 管理代理应用」勾选本机已安装应用"
                }
                TunnelRuntime.onStateChanged(VpnState.DISCONNECTED)
                return
            }
        }
        TunnelRuntime.onStateChanged(VpnState.CONNECTING)
        YamabikoVpnService.startMesh(
            context = this,
            exitSpec = spec,
            tunAddr = cfg.deviceTunAddr,
            routingPolicy = cfg.routingPolicy.wireValue,
            strictPrivacyDNS = cfg.strictPrivacyDNS,
            allowHTTP3 = cfg.allowHTTP3,
            appPackages = appPkgs,
            appRoutingMode = cfg.appRoutingMode.wireValue
        )
    }
}
