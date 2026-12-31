package com.theslugger.yamabiko.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.theslugger.tsubasa.routing.RoutingAction
import com.theslugger.tsubasa.routing.SplitRules
import com.theslugger.tsubasa.transport.TsubasaEngine
import com.theslugger.yamabiko.BuildConfig
import com.theslugger.yamabiko.data.AppUpdater
import com.theslugger.yamabiko.data.AppListLoadResult
import com.theslugger.yamabiko.data.AppListPermissionHelper
import com.theslugger.yamabiko.data.AppListPermissionStatus
import com.theslugger.yamabiko.data.CommonBypassApps
import com.theslugger.yamabiko.data.CommonProxyApps
import com.theslugger.yamabiko.data.InstalledAppEntry
import com.theslugger.yamabiko.data.RuleStatusInfo
import com.theslugger.yamabiko.model.AppConfig
import com.theslugger.yamabiko.model.AppRoutingMode
import com.theslugger.yamabiko.model.AppearancePreference
import com.theslugger.yamabiko.model.RoutingPolicy
import com.theslugger.yamabiko.model.ShinkansenLine
import com.theslugger.yamabiko.vpn.RuntimeUiState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.launch

@Composable
fun SettingsScreen(
    appConfig: AppConfig,
    ruleStatus: RuleStatusInfo,
    runtime: RuntimeUiState,
    currentLine: ShinkansenLine,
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
    onSetAllowHTTP3: (Boolean) -> Unit = {},
    onRefreshRules: () -> Unit,
    onSetThemeLine: (Int) -> Unit,
    onSetAppearance: (AppearancePreference) -> Unit,
    onClearLogs: () -> Unit,
    onRootGrantVpn: () -> Unit
) {
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    val uriHandler = LocalUriHandler.current
    var showAppPicker by remember { mutableStateOf(false) }
    var appPickerInitialSet by remember { mutableStateOf<Set<String>>(emptySet()) }
    var showCustomDomainsDialog by remember { mutableStateOf(false) }
    var appListResult by remember {
        mutableStateOf<AppListLoadResult?>(null)
    }
    var legalDialogContent by remember { mutableStateOf<Pair<String, String>?>(null) }

    LaunchedEffect(appListRefreshEpoch) {
        appListResult = withContext(Dispatchers.IO) {
            AppListPermissionHelper.loadInstalledAppsWithStatus(context)
        }
    }

    val installedApps = appListResult?.apps.orEmpty()
    val appListStatus = appListResult?.status ?: AppListPermissionStatus.GRANTED
    val supportsOemPerm = appListResult?.supportsOemRuntimePermission ?: false
    val isAppListRestricted = appListResult != null && appListStatus != AppListPermissionStatus.GRANTED

    val isProxySelectedMode = appConfig.appRoutingMode == AppRoutingMode.PROXY_SELECTED
    val activePresetSet = if (isProxySelectedMode) CommonProxyApps.packages else CommonBypassApps.packages
    val effectiveSelectedSet = remember(appConfig) {
        appConfig.effectiveAppPackages(CommonProxyApps.packages, CommonBypassApps.packages).toSet()
    }
    val visibleUserApps = remember(installedApps, activePresetSet, effectiveSelectedSet) {
        installedApps.filter { app ->
            !app.isSystem || app.hasLauncher || activePresetSet.contains(app.packageName) || effectiveSelectedSet.contains(app.packageName)
        }
    }
    val matchedInstalledCount = remember(installedApps, effectiveSelectedSet) {
        installedApps.count { effectiveSelectedSet.contains(it.packageName) }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // 1. Routing Policy, Rules Auto-Update & App Bypass
        SettingsSectionCard("分流策略与规则") {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    for (policy in RoutingPolicy.entries) {
                        FilterChip(
                            selected = appConfig.routingPolicy == policy,
                            onClick = { onSetRoutingPolicy(policy) },
                            label = { Text(policy.title) },
                            modifier = Modifier.weight(1f)
                        )
                    }
                }

                if (appConfig.routingPolicy == RoutingPolicy.RULE) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))
                    Text("应用分流模式", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        for (mode in AppRoutingMode.entries) {
                            FilterChip(
                                selected = appConfig.appRoutingMode == mode,
                                onClick = { onSetAppRoutingMode(mode) },
                                label = { Text(mode.title) },
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = if (isProxySelectedMode) "常用海外应用代理" else "常用国内应用直连",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Medium
                            )
                            Text(
                                text = "已选 $matchedInstalledCount 个应用",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(
                            checked = if (isProxySelectedMode) appConfig.proxyCommonApps else appConfig.bypassCommonApps,
                            onCheckedChange = onSetCommonAppsEnabled
                        )
                    }

                    if (isAppListRestricted) {
                        AppListPermissionBanner(
                            status = appListStatus,
                            supportsOemRuntimePermission = supportsOemPerm,
                            onRequestPermission = onRequestAppListPermission,
                            onOpenSettings = onOpenAppPermissionSettings,
                            onRefresh = onManualRefreshAppList
                        )
                    } else if (isProxySelectedMode && installedApps.isNotEmpty() && matchedInstalledCount == 0) {
                        Text(
                            text = "未勾选任何已安装应用",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error
                        )
                    }

                    OutlinedButton(
                        onClick = {
                            appPickerInitialSet = effectiveSelectedSet
                            showAppPicker = true
                        },
                        shape = CircleShape,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        val btnTitle = if (isProxySelectedMode) "管理代理应用" else "管理直连应用"
                        val suffix = if (isAppListRestricted) {
                            "（权限受限 · 已选 ${effectiveSelectedSet.size}）"
                        } else {
                            "（${matchedInstalledCount} / ${visibleUserApps.size}）"
                        }
                        Text("$btnTitle$suffix")
                    }

                    OutlinedButton(
                        onClick = { showCustomDomainsDialog = true },
                        shape = CircleShape,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        val totalCustomRules = appConfig.customRules.size +
                            appConfig.customDirectDomains.size +
                            appConfig.customProxyDomains.size
                        Text(
                            if (totalCustomRules > 0) "分流规则与试测（已设 $totalCustomRules 条）"
                            else "分流规则与试测"
                        )
                    }

                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("严格隐私 DNS", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                            Text(
                                text = "未知域名均经隧道解析",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(
                            checked = appConfig.strictPrivacyDNS,
                            onCheckedChange = onSetStrictPrivacyDNS
                        )
                    }
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("允许 HTTP/3 (QUIC)", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                        Text(
                            text = "关闭时自动回落 BBR 流",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = appConfig.allowHTTP3,
                        onCheckedChange = onSetAllowHTTP3
                    )
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("规则库版本", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                        Text(
                            text = "${ruleStatus.version} · ${ruleStatus.cidrCount} 网段 · ${SplitRules.directDomainCount} 直连 / ${SplitRules.proxyDomainCount} 代理域名",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    TextButton(
                        onClick = onRefreshRules,
                        enabled = !ruleStatus.updating
                    ) {
                        if (ruleStatus.updating) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                        } else {
                            Text("立即更新")
                        }
                    }
                }
            }
        }

        // 2. Shinkansen Theme Palette
        SettingsSectionCard("新干线主题配色") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                for (rowIdx in 0 until 3) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        for (colIdx in 0 until 2) {
                            val idx = rowIdx * 2 + colIdx
                            val line = ShinkansenLine.all[idx]
                            val selected = idx == currentLine.id
                            val swatch = Color(line.lightHex)
                            Surface(
                                modifier = Modifier
                                    .weight(1f)
                                    .clickable { onSetThemeLine(idx) },
                                shape = RoundedCornerShape(14.dp),
                                color = if (selected) swatch.copy(alpha = 0.14f) else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
                                border = if (selected) BorderStroke(1.5.dp, swatch) else null
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Box(
                                        modifier = Modifier
                                            .size(10.dp)
                                            .clip(CircleShape)
                                            .background(swatch)
                                    )
                                    Column {
                                        Text(line.name, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodySmall)
                                        Text(line.kana, fontSize = 10.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    }
                                }
                            }
                        }
                    }
                }

                Spacer(Modifier.height(4.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    for (pref in AppearancePreference.entries) {
                        FilterChip(
                            selected = appConfig.look.appearance == pref,
                            onClick = { onSetAppearance(pref) },
                            label = { Text(pref.title) },
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }
        }

        // 3. Runtime & Root Status
        SettingsSectionCard("运行环境") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("设备权限", style = MaterialTheme.typography.bodyMedium)
                    Text(
                        text = if (runtime.rootAvailable) "Root 已就绪 · 免弹窗 VPN" else "标准 Android VpnService",
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.SemiBold,
                        color = if (runtime.rootAvailable) Color(0xFF2EBF4F) else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("协议引擎", style = MaterialTheme.typography.bodyMedium)
                    Text(
                        text = TsubasaEngine.ENGINE_VERSION,
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                if (runtime.rootAvailable) {
                    OutlinedButton(
                        onClick = onRootGrantVpn,
                        shape = CircleShape,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("通过 Root 静默授予 VPN 权限 (appops)")
                    }
                }
            }
        }

        // 在线升级
        SettingsSectionCard("在线升级") {
            val scope = rememberCoroutineScope()
            var checking by remember { mutableStateOf(false) }
            var updateInfo by remember { mutableStateOf<AppUpdater.UpdateInfo?>(null) }
            var updateMsg by remember { mutableStateOf<String?>(null) }
            var downloading by remember { mutableStateOf(false) }
            var progress by remember { mutableIntStateOf(0) }
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("当前版本", style = MaterialTheme.typography.bodyMedium)
                    Text(
                        text = "${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                updateInfo?.let { info ->
                    Text(
                        text = "发现新版本 v${info.versionCode}（${info.tag}）",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.primary
                    )
                    if (info.notes.isNotBlank()) {
                        Text(
                            text = info.notes.take(300),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                updateMsg?.let {
                    Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                if (downloading) {
                    LinearProgressIndicator(progress = { progress / 100f }, modifier = Modifier.fillMaxWidth())
                    Text("下载中 $progress%", style = MaterialTheme.typography.bodySmall)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedButton(
                        onClick = {
                            checking = true; updateMsg = null
                            scope.launch {
                                try {
                                    val info = AppUpdater.checkUpdate(context)
                                    updateInfo = info
                                    if (info == null) updateMsg = "已是最新版本"
                                } catch (e: Exception) {
                                    updateMsg = "检查失败：${e.message}"
                                }
                                checking = false
                            }
                        },
                        enabled = !checking && !downloading,
                        shape = CircleShape,
                        modifier = Modifier.weight(1f)
                    ) { Text(if (checking) "检查中…" else "检查更新") }
                    if (updateInfo != null) {
                        Button(
                            onClick = {
                                val info = updateInfo ?: return@Button
                                downloading = true; progress = 0; updateMsg = null
                                scope.launch {
                                    try {
                                        val file = AppUpdater.downloadApk(context, info) { progress = it }
                                        downloading = false
                                        if (!AppUpdater.installApk(context, file)) {
                                            updateMsg = "请先允许「安装未知应用」，然后再点一次下载安装"
                                        }
                                    } catch (e: Exception) {
                                        downloading = false
                                        updateMsg = "下载失败：${e.message}"
                                    }
                                }
                            },
                            enabled = !downloading,
                            shape = CircleShape,
                            modifier = Modifier.weight(1f)
                        ) { Text("下载并安装") }
                    }
                }
            }
        }

        // 4. Diagnostics Logs
        SettingsSectionCard("隧道诊断日志") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TextButton(onClick = {
                        clipboard.setText(AnnotatedString(runtime.logs.logs.joinToString("\n")))
                    }) {
                        Text("复制全部")
                    }
                    TextButton(onClick = onClearLogs) {
                        Text("清空")
                    }
                }
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 120.dp, max = 280.dp)
                ) {
                    val text = if (runtime.logs.logs.isEmpty()) "连接后显示协议与多路径诊断日志…"
                    else runtime.logs.logs.joinToString("\n")
                    Text(
                        text = text,
                        modifier = Modifier
                            .verticalScroll(rememberScrollState())
                            .padding(10.dp),
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        lineHeight = 16.sp,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }
            }
        }

        // 5. License & Attribution
        SettingsSectionCard("许可与致谢") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Yamabiko (theslugger/yamabiko-slugger) 是基于 tsubasa 传输协议的独立非官方原生客户端，与 AFK-in-RL 无关且未获其背书。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = "许可协议：PolyForm Noncommercial License 1.0.0（仅限非商业用途）",
                    style = MaterialTheme.typography.bodySmall,
                    fontWeight = FontWeight.Medium
                )
                Text(
                    text = "https://polyformproject.org/licenses/noncommercial/1.0.0",
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.clickable {
                        runCatching {
                            uriHandler.openUri("https://polyformproject.org/licenses/noncommercial/1.0.0")
                        }
                    }
                )
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)",
                        modifier = Modifier.padding(10.dp),
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        lineHeight = 16.sp,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }
                Text(
                    text = "第三方组件与路由规则声明见随包附带的 THIRD_PARTY_NOTICES.md（含 Apache-2.0 / AndroidX / Jetpack Compose / Material3 及 gaoyifan/china-operator-ip（MIT）等）。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    TextButton(onClick = {
                        legalDialogContent = "LICENSE" to loadBundledLegalAsset(context, "LICENSE")
                    }) {
                        Text("LICENSE")
                    }
                    TextButton(onClick = {
                        legalDialogContent = "NOTICE" to loadBundledLegalAsset(context, "NOTICE")
                    }) {
                        Text("NOTICE")
                    }
                    TextButton(onClick = {
                        legalDialogContent = "第三方声明" to loadBundledLegalAsset(context, "THIRD_PARTY_NOTICES.md")
                    }) {
                        Text("THIRD_PARTY_NOTICES")
                    }
                }
            }
        }

        Spacer(Modifier.height(12.dp))
    }

    if (showAppPicker) {
        AppRoutingPickerDialog(
            mode = appConfig.appRoutingMode,
            allApps = installedApps,
            appListStatus = appListStatus,
            supportsOemRuntimePermission = supportsOemPerm,
            presetSet = activePresetSet,
            selectedSet = effectiveSelectedSet,
            manualCustomPackages = if (isProxySelectedMode) appConfig.customProxyApps else appConfig.customBypassApps,
            onToggleApp = onSetAppSelected,
            onResetPreset = onResetAppSelectionToPreset,
            onClearAll = onClearAppSelection,
            onRequestPermission = onRequestAppListPermission,
            onOpenSettings = onOpenAppPermissionSettings,
            onRefresh = onManualRefreshAppList,
            onDismiss = {
                showAppPicker = false
                if (effectiveSelectedSet != appPickerInitialSet) {
                    onApplyAppRoutingChanges()
                }
            }
        )
    }

    if (showCustomDomainsDialog) {
        CustomRulesEditorDialog(
            initialRules = appConfig.customRules,
            legacyDirect = appConfig.customDirectDomains,
            legacyProxy = appConfig.customProxyDomains,
            onSave = { rules ->
                showCustomDomainsDialog = false
                onSetCustomRules(rules)
            },
            onDismiss = { showCustomDomainsDialog = false }
        )
    }

    legalDialogContent?.let { (title, body) ->
        AlertDialog(
            onDismissRequest = { legalDialogContent = null },
            title = { Text(title, fontWeight = FontWeight.Bold) },
            text = {
                Text(
                    text = body,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 380.dp)
                        .verticalScroll(rememberScrollState()),
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    lineHeight = 16.sp
                )
            },
            confirmButton = {
                TextButton(onClick = { legalDialogContent = null }) {
                    Text("关闭")
                }
            }
        )
    }
}

private fun loadBundledLegalAsset(context: android.content.Context, fileName: String): String {
    return try {
        context.assets.open(fileName).bufferedReader(Charsets.UTF_8).use { it.readText() }
    } catch (_: Exception) {
        "当前构建未打包 $fileName，请参阅仓库根目录中的对应文件。"
    }
}

@Composable
private fun AppListPermissionBanner(
    status: AppListPermissionStatus,
    supportsOemRuntimePermission: Boolean,
    onRequestPermission: () -> Unit,
    onOpenSettings: () -> Unit,
    onRefresh: () -> Unit
) {
    val headline = when (status) {
        AppListPermissionStatus.OEM_PERMISSION_DENIED -> "未授予「读取应用列表」权限"
        AppListPermissionStatus.RESTRICTED_EMPTY -> "系统限制了应用列表（返回为空）"
        AppListPermissionStatus.GRANTED -> return
    }
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.55f),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.45f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text(
                text = headline,
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onErrorContainer
            )
            Text(
                text = "部分系统（小米 / OPPO / vivo / 华为等）默认拒绝或返回空白应用列表，导致应用分流无法读取本机应用。请先授权（应用信息 → 权限管理 → 读取应用列表 → 允许），返回后将自动刷新。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onErrorContainer
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (supportsOemRuntimePermission) {
                    Button(onClick = onRequestPermission) {
                        Text("请求权限", fontSize = 12.sp)
                    }
                }
                OutlinedButton(onClick = onOpenSettings) {
                    Text("前往系统设置", fontSize = 12.sp)
                }
                TextButton(onClick = onRefresh) {
                    Text("刷新", fontSize = 12.sp)
                }
            }
        }
    }
}

@Composable
private fun AppRoutingPickerDialog(
    mode: AppRoutingMode,
    allApps: List<InstalledAppEntry>,
    appListStatus: AppListPermissionStatus,
    supportsOemRuntimePermission: Boolean,
    presetSet: Set<String>,
    selectedSet: Set<String>,
    manualCustomPackages: List<String>,
    onToggleApp: (String, Boolean) -> Unit,
    onResetPreset: () -> Unit,
    onClearAll: () -> Unit,
    onRequestPermission: () -> Unit,
    onOpenSettings: () -> Unit,
    onRefresh: () -> Unit,
    onDismiss: () -> Unit
) {
    val isProxyMode = mode == AppRoutingMode.PROXY_SELECTED
    var query by remember { mutableStateOf("") }
    var filterTab by remember { mutableStateOf(0) } // 0 = 全部, 1 = 已勾选, 2 = 推荐
    var showSystemApps by remember { mutableStateOf(false) }
    var manualPkgInput by remember { mutableStateOf("") }
    var autoPromptedOnce by remember { mutableStateOf(false) }

    // If the ROM supports the runtime GET_INSTALLED_APPS dialog and it is currently denied,
    // prompt once automatically when the user opens the app picker.
    LaunchedEffect(appListStatus, supportsOemRuntimePermission) {
        if (!autoPromptedOnce &&
            appListStatus == AppListPermissionStatus.OEM_PERMISSION_DENIED &&
            supportsOemRuntimePermission
        ) {
            autoPromptedOnce = true
            onRequestPermission()
        }
    }

    val combinedApps = remember(allApps, manualCustomPackages) {
        val known = allApps.map { it.packageName }.toHashSet()
        val extras = manualCustomPackages
            .filter { it.isNotBlank() && !known.contains(it) }
            .map { InstalledAppEntry(packageName = it, label = it, isSystem = false, hasLauncher = true) }
        allApps + extras
    }

    val filtered = remember(combinedApps, presetSet, selectedSet, query, filterTab, showSystemApps) {
        val q = query.trim().lowercase()
        combinedApps.filter { app ->
            val isSelected = selectedSet.contains(app.packageName)
            val isPreset = presetSet.contains(app.packageName)
            val passesSystem = showSystemApps || !app.isSystem || app.hasLauncher || isPreset || isSelected
            val passesTab = when (filterTab) {
                1 -> isSelected
                2 -> isPreset
                else -> true
            }
            val passesQuery = q.isEmpty() ||
                app.label.lowercase().contains(q) ||
                app.packageName.lowercase().contains(q)
            passesSystem && passesTab && passesQuery
        }.sortedWith(
            compareByDescending<InstalledAppEntry> { selectedSet.contains(it.packageName) }
                .thenByDescending { presetSet.contains(it.packageName) }
                .thenBy { it.label }
        )
    }
    val selectedVisibleCount = remember(combinedApps, selectedSet) {
        combinedApps.count { selectedSet.contains(it.packageName) }
    }
    val installedPkgSet = remember(allApps) { allApps.map { it.packageName }.toHashSet() }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                text = if (isProxyMode) "应用分流管理（勾选为走代理）" else "应用分流管理（勾选为直连）",
                style = MaterialTheme.typography.titleMedium
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (appListStatus != AppListPermissionStatus.GRANTED) {
                    AppListPermissionBanner(
                        status = appListStatus,
                        supportsOemRuntimePermission = supportsOemRuntimePermission,
                        onRequestPermission = onRequestPermission,
                        onOpenSettings = onOpenSettings,
                        onRefresh = onRefresh
                    )
                } else {
                    Text(
                        text = if (isProxyMode) "勾选的应用走代理，其余直连" else "勾选的应用直连，其余走规则",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    placeholder = { Text("搜索应用名称或包名") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    FilterChip(
                        selected = filterTab == 0,
                        onClick = { filterTab = 0 },
                        label = { Text("全部", fontSize = 12.sp) }
                    )
                    FilterChip(
                        selected = filterTab == 1,
                        onClick = { filterTab = 1 },
                        label = { Text("已选 $selectedVisibleCount", fontSize = 12.sp) }
                    )
                    FilterChip(
                        selected = filterTab == 2,
                        onClick = { filterTab = 2 },
                        label = { Text("推荐", fontSize = 12.sp) }
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.clickable { showSystemApps = !showSystemApps }
                    ) {
                        Checkbox(
                            checked = showSystemApps,
                            onCheckedChange = { showSystemApps = it }
                        )
                        Text("显示系统应用", style = MaterialTheme.typography.bodySmall)
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        TextButton(onClick = onResetPreset) {
                            Text("恢复推荐", fontSize = 12.sp)
                        }
                        TextButton(onClick = onClearAll) {
                            Text("清空", fontSize = 12.sp)
                        }
                    }
                }
                if (appListStatus != AppListPermissionStatus.GRANTED) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        OutlinedTextField(
                            value = manualPkgInput,
                            onValueChange = { manualPkgInput = it },
                            placeholder = { Text("手动包名，如 org.telegram.messenger", fontSize = 12.sp) },
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                        TextButton(
                            onClick = {
                                val pkg = manualPkgInput.trim()
                                if (pkg.contains('.') && !pkg.contains(' ')) {
                                    onToggleApp(pkg, true)
                                    manualPkgInput = ""
                                }
                            }
                        ) {
                            Text("添加")
                        }
                    }
                }
                if (filtered.isEmpty()) {
                    Text(
                        text = if (appListStatus != AppListPermissionStatus.GRANTED) {
                            "未读取到已安装应用。请点击上方「请求权限」或「前往系统设置」开启「读取应用列表」后返回自动刷新，或直接按包名手动添加。"
                        } else {
                            "没有匹配的应用。"
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )
                } else {
                    LazyColumn(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 280.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        items(filtered, key = { it.packageName }) { app ->
                            val checked = selectedSet.contains(app.packageName)
                            val isPreset = presetSet.contains(app.packageName)
                            val isManualOnly = !installedPkgSet.contains(app.packageName)
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { onToggleApp(app.packageName, !checked) }
                                    .padding(vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Checkbox(
                                    checked = checked,
                                    onCheckedChange = { onToggleApp(app.packageName, it) }
                                )
                                Column(modifier = Modifier.weight(1f)) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                                    ) {
                                        Text(
                                            text = app.label,
                                            style = MaterialTheme.typography.bodyMedium,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        if (isManualOnly) {
                                            Text(
                                                text = "手动",
                                                fontSize = 10.sp,
                                                color = MaterialTheme.colorScheme.tertiary
                                            )
                                        } else if (isPreset) {
                                            Text(
                                                text = if (isProxyMode) "推荐" else "常用",
                                                fontSize = 10.sp,
                                                color = MaterialTheme.colorScheme.primary
                                            )
                                        }
                                    }
                                    Text(
                                        text = app.packageName,
                                        style = MaterialTheme.typography.bodySmall,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 10.sp,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("完成") }
        }
    )
}

@Composable
private fun CustomRulesEditorDialog(
    initialRules: List<String>,
    legacyDirect: List<String>,
    legacyProxy: List<String>,
    onSave: (List<String>) -> Unit,
    onDismiss: () -> Unit
) {
    val initialText = remember(initialRules, legacyDirect, legacyProxy) {
        val merged = LinkedHashSet<String>()
        merged.addAll(initialRules)
        for (d in legacyProxy) SplitRules.normalizeDomainRule(d)?.let { merged.add("suffix,$it,proxy") }
        for (d in legacyDirect) SplitRules.normalizeDomainRule(d)?.let { merged.add("suffix,$it,direct") }
        merged.joinToString("\n")
    }
    var rulesText by remember(initialText) { mutableStateOf(initialText) }
    var testInput by remember { mutableStateOf("") }

    val parsed = remember(rulesText) { SplitRules.parseRulesText(rulesText) }
    val validRules = parsed.first
    val invalidLines = parsed.second
    val testResult = remember(testInput, validRules) {
        if (testInput.isBlank()) null else SplitRules.testTarget(testInput, draftRules = validRules)
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("分流规则与试测", fontWeight = FontWeight.Bold) },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedTextField(
                    value = testInput,
                    onValueChange = { testInput = it },
                    label = { Text("规则试测") },
                    placeholder = { Text("域名 / IP / URL，如 x.com:443") },
                    singleLine = true,
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    modifier = Modifier.fillMaxWidth()
                )
                if (testResult != null) {
                    val (badgeText, badgeBg, badgeFg) = when (testResult.action) {
                        RoutingAction.DIRECT -> Triple("直连", Color(0xFF2EBF4F).copy(alpha = 0.16f), Color(0xFF1F9D45))
                        RoutingAction.PROXY -> Triple("代理", MaterialTheme.colorScheme.primaryContainer, MaterialTheme.colorScheme.onPrimaryContainer)
                        RoutingAction.BLOCK -> Triple("拦截", MaterialTheme.colorScheme.errorContainer, MaterialTheme.colorScheme.onErrorContainer)
                        null -> Triple("智能", MaterialTheme.colorScheme.surfaceVariant, MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Surface(shape = RoundedCornerShape(6.dp), color = badgeBg) {
                            Text(
                                text = badgeText,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = badgeFg
                            )
                        }
                        Text(
                            text = testResult.matchedRule,
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))

                OutlinedTextField(
                    value = rulesText,
                    onValueChange = { rulesText = it },
                    label = { Text("规则 (domain/suffix/keyword/cidr/port,目标,direct/proxy/block)") },
                    placeholder = {
                        Text(
                            "suffix,example.com,proxy\ncidr,203.0.113.0/24,direct\nport,853,block",
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp
                        )
                    },
                    minLines = 6,
                    maxLines = 12,
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    modifier = Modifier.fillMaxWidth()
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "有效 ${validRules.size} 条",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (invalidLines.isNotEmpty()) {
                        Text(
                            text = "无效 ${invalidLines.size} 行: ${invalidLines.first()}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.error,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.padding(start = 8.dp)
                        )
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { onSave(validRules) }) { Text("保存") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("取消") }
        }
    )
}

@Composable
private fun SettingsSectionCard(
    title: String,
    content: @Composable () -> Unit
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            content()
        }
    }
}
