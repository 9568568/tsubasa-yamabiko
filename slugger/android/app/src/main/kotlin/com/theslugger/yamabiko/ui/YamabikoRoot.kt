package com.theslugger.yamabiko.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.rounded.LightMode
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.RestartAlt
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.theslugger.tsubasa.mesh.MeshAnswer
import com.theslugger.tsubasa.mesh.MeshAsk
import com.theslugger.tsubasa.mesh.runtime.MeshExitSpec
import com.theslugger.tsubasa.mesh.runtime.MeshHttpClient
import com.theslugger.tsubasa.transport.NodeProbeResult
import com.theslugger.tsubasa.transport.ServerEndpoint
import com.theslugger.yamabiko.data.RuleStatusInfo
import com.theslugger.yamabiko.model.AppConfig
import com.theslugger.yamabiko.model.AppRoutingMode
import com.theslugger.yamabiko.model.AppearancePreference
import com.theslugger.yamabiko.model.NodeConfig
import com.theslugger.yamabiko.model.RoutingPolicy
import com.theslugger.yamabiko.model.ShinkansenLine
import com.theslugger.yamabiko.vpn.RuntimeUiState
import com.theslugger.yamabiko.vpn.VpnState
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun YamabikoRoot(
    appConfig: AppConfig,
    ruleStatus: RuleStatusInfo,
    runtime: RuntimeUiState,
    line: ShinkansenLine,
    darkTheme: Boolean,
    toastMessage: String?,
    onConsumeToast: () -> Unit,
    pendingImportNode: NodeConfig? = null,
    onConfirmPendingImport: (NodeConfig, Boolean) -> Unit = { _, _ -> },
    onDismissPendingImport: () -> Unit = {},
    onToggleConnection: () -> Unit,
    onRestartConnection: () -> Unit = {},
    onSelectNode: (String) -> Unit,
    onUpsertNode: (NodeConfig) -> Unit,
    onImportNodes: (List<NodeConfig>) -> Unit = { list -> list.forEach(onUpsertNode) },
    onDeleteNode: (String) -> Unit,
    onSetRoutingPolicy: (RoutingPolicy) -> Unit,
    onSetStrictPrivacyDNS: (Boolean) -> Unit = {},
    onSetCustomDomains: (List<String>, List<String>) -> Unit = { _, _ -> },
    onSetCustomRules: (List<String>) -> Unit = {},
    onSetAppRoutingMode: (AppRoutingMode) -> Unit = {},
    onSetCommonAppsEnabled: (Boolean) -> Unit,
    onSetAppSelected: (String, Boolean) -> Unit,
    onResetAppSelectionToPreset: () -> Unit = {},
    onClearAppSelection: () -> Unit = {},
    onApplyAppRoutingChanges: () -> Unit = {},
    appListRefreshEpoch: Int = 0,
    onRequestAppListPermission: () -> Unit = {},
    onOpenAppPermissionSettings: () -> Unit = {},
    onManualRefreshAppList: () -> Unit = {},
    showAppListPermissionPrompt: Boolean = false,
    supportsOemAppListPermission: Boolean = false,
    onDismissAppListPermissionPrompt: () -> Unit = {},
    onConnectWithoutWhitelistGuard: () -> Unit = {},
    onSetAllowHTTP3: (Boolean) -> Unit = {},
    onProbeNodes: () -> Unit = {},
    nodeProbeResults: Map<String, NodeProbeResult> = emptyMap(),
    probingNodes: Boolean = false,
    onRefreshRules: () -> Unit,
    onSetThemeLine: (Int) -> Unit,
    onSetAppearance: (AppearancePreference) -> Unit,
    onClearLogs: () -> Unit,
    onRootGrantVpn: () -> Unit,
    pendingJoinLine: String? = null,
    onConsumePendingJoinLine: () -> Unit = {},
    onCreateMeshNetwork: (String) -> Result<String> = { Result.failure(IllegalStateException("unavailable")) },
    onJoinMeshLine: (String, String) -> Result<Unit> = { _, _ -> Result.failure(IllegalStateException("unavailable")) },
    onLeaveMeshNetwork: (String?) -> Unit = {},
    onDoMeshAsk: (MeshAsk) -> Result<MeshAnswer> = { Result.failure(IllegalStateException("unavailable")) },
    onSelectMeshExit: (MeshExitSpec?, Boolean) -> Unit = { _, _ -> },
    onSetMeshFindEnabled: (Boolean) -> Unit = {},
    meshHttpClientProvider: () -> MeshHttpClient = { throw IllegalStateException("mesh unavailable") },
    onShowMessage: (String) -> Unit = {}
) {
    var selectedTab by rememberSaveable { mutableIntStateOf(0) }
    val snackbarHostState = remember { SnackbarHostState() }

    LaunchedEffect(pendingJoinLine) {
        if (!pendingJoinLine.isNullOrBlank()) {
            selectedTab = 2
        }
    }

    LaunchedEffect(toastMessage) {
        if (!toastMessage.isNullOrEmpty()) {
            snackbarHostState.showSnackbar(toastMessage)
            onConsumeToast()
        }
    }

    LaunchedEffect(runtime.lastError) {
        val err = runtime.lastError
        if (!err.isNullOrEmpty()) {
            snackbarHostState.showSnackbar(err)
        }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            TopAppBar(
                title = {
                    val title = when (selectedTab) {
                        0 -> "Yamabiko"
                        1 -> "节点"
                        2 -> "设备"
                        else -> "设置"
                    }
                    Text(title, fontWeight = FontWeight.Bold)
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background
                ),
                actions = {
                    if (runtime.vpnState == VpnState.CONNECTED) {
                        Text(
                            text = String.format(
                                Locale.US, "↓%.1f ↑%.1f Mbps",
                                runtime.currentDownMbps, runtime.currentUpMbps
                            ),
                            style = MaterialTheme.typography.labelMedium,
                            fontFamily = FontFamily.Monospace,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        IconButton(onClick = onRestartConnection) {
                            Icon(
                                imageVector = Icons.Rounded.RestartAlt,
                                contentDescription = "重启连接"
                            )
                        }
                    }
                    IconButton(onClick = {
                        val next = when (appConfig.look.appearance) {
                            AppearancePreference.SYSTEM -> if (darkTheme) AppearancePreference.LIGHT else AppearancePreference.DARK
                            AppearancePreference.LIGHT -> AppearancePreference.DARK
                            AppearancePreference.DARK -> AppearancePreference.LIGHT
                        }
                        onSetAppearance(next)
                    }) {
                        Icon(
                            imageVector = if (darkTheme) Icons.Rounded.LightMode else Icons.Rounded.DarkMode,
                            contentDescription = "切换浅色/深色模式"
                        )
                    }
                }
            )
        },
        bottomBar = {
            NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                NavigationBarItem(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    icon = { Icon(Icons.Rounded.Speed, contentDescription = null) },
                    label = { Text("运行") }
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = { Icon(Icons.Rounded.Hub, contentDescription = null) },
                    label = { Text("节点") }
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    icon = { Icon(Icons.Rounded.Devices, contentDescription = null) },
                    label = { Text("设备") }
                )
                NavigationBarItem(
                    selected = selectedTab == 3,
                    onClick = { selectedTab = 3 },
                    icon = { Icon(Icons.Rounded.Settings, contentDescription = null) },
                    label = { Text("设置") }
                )
            }
        }
    ) { innerPadding ->
        Box(modifier = Modifier.padding(innerPadding)) {
            when (selectedTab) {
                0 -> DashboardScreen(
                    activeNode = appConfig.activeNode,
                    nodes = appConfig.nodes,
                    routingPolicy = appConfig.routingPolicy,
                    runtime = runtime,
                    onToggleConnection = onToggleConnection,
                    onSetRoutingPolicy = onSetRoutingPolicy,
                    onSwitchToNodes = { selectedTab = 1 },
                    onSelectNode = onSelectNode
                )
                1 -> NodesScreen(
                    appConfig = appConfig,
                    runtime = runtime,
                    probeResults = nodeProbeResults,
                    probingNodes = probingNodes,
                    onProbeNodes = onProbeNodes,
                    onSelectNode = onSelectNode,
                    onUpsertNode = onUpsertNode,
                    onImportNodes = onImportNodes,
                    onDeleteNode = onDeleteNode
                )
                2 -> MachinesScreen(
                    runtime = runtime,
                    pendingJoinLine = pendingJoinLine,
                    onConsumePendingJoinLine = onConsumePendingJoinLine,
                    onCreateNetwork = onCreateMeshNetwork,
                    onJoinLine = onJoinMeshLine,
                    onLeaveNetwork = onLeaveMeshNetwork,
                    onDoAsk = onDoMeshAsk,
                    onSelectMeshExit = onSelectMeshExit,
                    onSetFindEnabled = onSetMeshFindEnabled,
                    httpClientProvider = meshHttpClientProvider,
                    onNotify = onShowMessage
                )
                else -> SettingsScreen(
                    appConfig = appConfig,
                    ruleStatus = ruleStatus,
                    runtime = runtime,
                    currentLine = line,
                    onSetRoutingPolicy = onSetRoutingPolicy,
                    onSetAppRoutingMode = onSetAppRoutingMode,
                    onSetCommonAppsEnabled = onSetCommonAppsEnabled,
                    onSetAppSelected = onSetAppSelected,
                    onResetAppSelectionToPreset = onResetAppSelectionToPreset,
                    onClearAppSelection = onClearAppSelection,
                    onApplyAppRoutingChanges = onApplyAppRoutingChanges,
                    appListRefreshEpoch = appListRefreshEpoch,
                    onRequestAppListPermission = onRequestAppListPermission,
                    onOpenAppPermissionSettings = onOpenAppPermissionSettings,
                    onManualRefreshAppList = onManualRefreshAppList,
                    onSetStrictPrivacyDNS = onSetStrictPrivacyDNS,
                    onSetCustomDomains = onSetCustomDomains,
                    onSetCustomRules = onSetCustomRules,
                    onSetAllowHTTP3 = onSetAllowHTTP3,
                    onRefreshRules = onRefreshRules,
                    onSetThemeLine = onSetThemeLine,
                    onSetAppearance = onSetAppearance,
                    onClearLogs = onClearLogs,
                    onRootGrantVpn = onRootGrantVpn
                )
            }
        }
    }

    if (pendingImportNode != null) {
        DeepLinkImportConfirmDialog(
            node = pendingImportNode,
            defaultSelectAsActive = appConfig.nodes.isEmpty(),
            onConfirm = { selectAsActive -> onConfirmPendingImport(pendingImportNode, selectAsActive) },
            onDismiss = onDismissPendingImport
        )
    }

    if (showAppListPermissionPrompt) {
        AlertDialog(
            onDismissRequest = onDismissAppListPermissionPrompt,
            title = { Text("需要「读取应用列表」权限", fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "系统默认拒绝或返回了空白应用列表，导致「仅代理勾选」分流无法识别已安装的应用。",
                        style = MaterialTheme.typography.bodyMedium
                    )
                    Text(
                        text = "请授予「读取应用列表」权限后重新连接（小米 / OPPO / vivo / 华为等机型如未弹窗，请点「前往系统设置 -> 权限管理 -> 读取应用列表 -> 允许」）。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            },
            confirmButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (supportsOemAppListPermission) {
                        Button(onClick = {
                            onDismissAppListPermissionPrompt()
                            onRequestAppListPermission()
                        }) {
                            Text("授予权限")
                        }
                    }
                    TextButton(onClick = {
                        onDismissAppListPermissionPrompt()
                        onOpenAppPermissionSettings()
                    }) {
                        Text("前往系统设置")
                    }
                }
            },
            dismissButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    TextButton(onClick = onConnectWithoutWhitelistGuard) {
                        Text("暂不授权直接连")
                    }
                    TextButton(onClick = onDismissAppListPermissionPrompt) {
                        Text("取消")
                    }
                }
            }
        )
    }
}

@Composable
private fun DeepLinkImportConfirmDialog(
    node: NodeConfig,
    defaultSelectAsActive: Boolean,
    onConfirm: (Boolean) -> Unit,
    onDismiss: () -> Unit
) {
    val endpoint = remember(node.server) { ServerEndpoint.parse(node.server) }
    val sni = node.effectiveCoverDomain
    val sniUnverified = !node.isMimicMode && (sni.isEmpty() || node.tcpInsecure)
    var selectAsActive by remember(node.id, defaultSelectAsActive) { mutableStateOf(defaultSelectAsActive) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("确认导入外部节点", fontWeight = FontWeight.Bold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        ImportDetailRow("节点名称", node.name.ifEmpty { node.server })
                        ImportDetailRow("服务器主机", endpoint?.host ?: node.server, monospace = true)
                        ImportDetailRow("端口", endpoint?.port?.toString() ?: "未知", monospace = true)
                        ImportDetailRow(
                            if (node.isMimicMode) "伪装域名" else "TLS SNI",
                            sni.ifEmpty { if (node.isMimicMode) "自动选站" else "未设置" },
                            monospace = sni.isNotEmpty()
                        )
                        ImportDetailRow("传输 / 伪装", "${node.transport} · ${node.obfsShortName}")
                        if (node.also.isNotEmpty()) {
                            ImportDetailRow("备用地址", node.also.joinToString(", "), monospace = true)
                        }
                        if (node.ports.isNotBlank()) {
                            ImportDetailRow("UDP 端口", node.ports, monospace = true)
                        }
                        ImportDetailRow(
                            "后量子加密",
                            if (node.pqEnabled || node.isMimicMode) "ML-KEM-768" else "关闭"
                        )
                    }
                }

                if (node.usesFakeTCPFallbackOnAndroid) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.secondaryContainer,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = "非 Root 下 Fake-TCP 将自动回落至 TCP/TLS。",
                            modifier = Modifier.padding(10.dp),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSecondaryContainer
                        )
                    }
                }

                if (sniUnverified) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.errorContainer,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = "未配置 TLS SNI 或已跳过校验，无法验证证书主机名，请确认来源可信。",
                            modifier = Modifier.padding(10.dp),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onErrorContainer
                        )
                    }
                }

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { selectAsActive = !selectAsActive },
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Checkbox(
                        checked = selectAsActive,
                        onCheckedChange = { selectAsActive = it }
                    )
                    Text(
                        text = "保存后设为当前活动节点",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
        },
        confirmButton = {
            Button(onClick = { onConfirm(selectAsActive) }) {
                Text("确认导入")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("取消")
            }
        }
    )
}

@Composable
private fun ImportDetailRow(label: String, value: String, monospace: Boolean = false) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            fontWeight = FontWeight.Medium,
            fontFamily = if (monospace) FontFamily.Monospace else FontFamily.Default
        )
    }
}
