package com.theslugger.yamabiko.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Router
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.SystemUpdateAlt
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SecondaryScrollableTabRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.theslugger.tsubasa.mesh.MeshAnswer
import com.theslugger.tsubasa.mesh.MeshAsk
import com.theslugger.tsubasa.mesh.MeshCert
import com.theslugger.tsubasa.mesh.MeshGiven
import com.theslugger.tsubasa.mesh.MeshMachineRef
import com.theslugger.tsubasa.mesh.MeshQrCode
import com.theslugger.tsubasa.mesh.MeshText
import com.theslugger.tsubasa.mesh.runtime.MeshExitSpec
import com.theslugger.tsubasa.mesh.runtime.MeshHttpClient
import com.theslugger.tsubasa.mesh.runtime.MeshNetworkState
import com.theslugger.tsubasa.mesh.runtime.MeshPeerSnapshot
import com.theslugger.tsubasa.mesh.runtime.MeshRuntime
import com.theslugger.tsubasa.mesh.runtime.MeshSnapshot
import com.theslugger.tsubasa.mesh.runtime.MeshThing
import com.theslugger.tsubasa.mesh.runtime.RemoteAbout
import com.theslugger.tsubasa.mesh.runtime.RemoteTrialResult
import com.theslugger.tsubasa.mesh.runtime.RemoteUpdateInfo
import com.theslugger.yamabiko.vpn.RuntimeUiState
import com.theslugger.yamabiko.vpn.VpnState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.math.roundToInt

/**
 * Material 3 `Machines` tab for Android Native Mesh (`v313.05`):
 * - Network onboarding (Create with one-time `tsubasa-owner:` backup / Join via `tsubasa-join:` or `tsubasa-share:`)
 * - Railway-strip peer list (`NAME.internal`, `10.x.y.z`, online/direct/relayed status & RTT)
 * - Exit selector (`Direct`, `NAME.internal`, `BY>NAME.internal`) with 1-tap VPN switching
 * - Invite & Guest Share sheet with copyable line + pure-Kotlin Canvas QR rendering (`MeshQrCode` v1-13)
 * - Remote Peer Inspector over `tsubasa:` HTTP/1.1 (`/v1/about`, `Things`, connections, logs, 60s trial settings/update, revoke)
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun MachinesScreen(
    runtime: RuntimeUiState,
    pendingJoinLine: String?,
    onConsumePendingJoinLine: () -> Unit,
    onCreateNetwork: (String) -> Result<String>,
    onJoinLine: (String, String) -> Result<Unit>,
    onLeaveNetwork: (String?) -> Unit,
    onDoAsk: (MeshAsk) -> Result<MeshAnswer>,
    onSelectMeshExit: (MeshExitSpec?, Boolean) -> Unit,
    onSetFindEnabled: (Boolean) -> Unit,
    httpClientProvider: () -> MeshHttpClient,
    onNotify: (String) -> Unit
) {
    val context = LocalContext.current
    val mesh = runtime.mesh
    val defaultMachineName = remember {
        MeshCert.sanitizeName(Build.MODEL ?: "android")
    }

    var createdOwnerKey by remember { mutableStateOf<String?>(null) }
    var showInviteSheet by remember { mutableStateOf(false) }
    var showJoinShareDialog by remember { mutableStateOf(false) }
    var joinDialogInitialLine by remember { mutableStateOf("") }
    var inspectedPeer by remember { mutableStateOf<MeshPeerSnapshot?>(null) }
    var showLeaveConfirm by remember { mutableStateOf(false) }

    LaunchedEffect(pendingJoinLine) {
        if (!pendingJoinLine.isNullOrBlank()) {
            joinDialogInitialLine = pendingJoinLine
            showJoinShareDialog = true
            onConsumePendingJoinLine()
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        if (mesh.state == MeshNetworkState.OFF) {
            item {
                MeshOnboardingCard(
                    defaultName = defaultMachineName,
                    onCreate = { name ->
                        onCreateNetwork(name)
                            .onSuccess { ownerKey -> createdOwnerKey = ownerKey }
                            .onFailure { onNotify("创建失败: ${it.message}") }
                    },
                    onJoin = { line, name ->
                        onJoinLine(line, name)
                            .onSuccess { onNotify(if (MeshText.isShare(line)) "已加入分享设备" else "已加入网格，正在同步节点…") }
                            .onFailure { onNotify("加入失败: ${it.message}") }
                    }
                )
            }
        } else {
            item {
                MeshSummaryCard(
                    mesh = mesh,
                    vpnState = runtime.vpnState,
                    onInviteClick = { showInviteSheet = true },
                    onJoinShareClick = {
                        joinDialogInitialLine = ""
                        showJoinShareDialog = true
                    },
                    onLeaveClick = { showLeaveConfirm = true }
                )
            }

            item {
                MeshExitSelectorCard(
                    mesh = mesh,
                    vpnState = runtime.vpnState,
                    meshOnlyVpn = runtime.meshOnlyVpn,
                    onSelectExit = onSelectMeshExit
                )
            }

            item {
                Text(
                    text = "网格设备 (${mesh.peers.size})",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 4.dp, start = 4.dp)
                )
            }

            items(mesh.peers, key = { it.id }) { peer ->
                MeshPeerCard(
                    peer = peer,
                    accent = MaterialTheme.colorScheme.primary,
                    onClick = { inspectedPeer = peer },
                    onCopyAddress = {
                        copyToClipboard(context, peer.fqdn)
                        onNotify("已复制 ${peer.fqdn}")
                    }
                )
            }

            if (mesh.invitations.isNotEmpty()) {
                item {
                    Text(
                        text = "待使用邀请 (${mesh.invitations.size})",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(top = 4.dp, start = 4.dp)
                    )
                }
                items(mesh.invitations, key = { it.id }) { inv ->
                    Card(
                        shape = RoundedCornerShape(16.dp),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 14.dp, vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = if (inv.isGuest) "访客分享 (${inv.only.size} 项)" else "设备邀请 (${inv.rights})",
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.Medium
                                )
                                Text(
                                    text = "有效期至 ${formatExpiry(inv.untilMs)}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                formatLostReason(inv.lost)?.let { reason ->
                                    Text(
                                        text = reason,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.error
                                    )
                                }
                            }
                            TextButton(
                                onClick = {
                                    onDoAsk(MeshAsk(doAction = "out", who = inv.id))
                                        .onSuccess { onNotify("已撤销该邀请") }
                                        .onFailure { onNotify("撤销失败: ${it.message}") }
                                }
                            ) {
                                Text("撤销", color = MaterialTheme.colorScheme.error)
                            }
                        }
                    }
                }
            }
        }

        if (mesh.shares.isNotEmpty()) {
            item {
                Text(
                    text = "他人分享 (${mesh.shares.size})",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 6.dp, start = 4.dp)
                )
            }
            items(mesh.shares, key = { it.shareId }) { share ->
                Card(
                    shape = RoundedCornerShape(16.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = "分享组 #${share.shareId.take(6)} · ${share.state.name}",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold
                            )
                            IconButton(onClick = { onLeaveNetwork(share.shareId) }) {
                                Icon(
                                    Icons.Rounded.DeleteOutline,
                                    contentDescription = "移除此分享",
                                    tint = MaterialTheme.colorScheme.error
                                )
                            }
                        }
                        if (share.peers.isEmpty()) {
                            Text(
                                text = "正在连接分享节点…",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        } else {
                            for (sp in share.peers) {
                                MeshPeerCard(
                                    peer = sp,
                                    accent = MaterialTheme.colorScheme.secondary,
                                    onClick = { inspectedPeer = sp },
                                    onCopyAddress = {
                                        copyToClipboard(context, sp.fqdn)
                                        onNotify("已复制 ${sp.fqdn}")
                                    }
                                )
                            }
                        }
                    }
                }
            }
        }

        // DHT Rendezvous toggle card
        item {
            Card(
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = "DHT 节点发现",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium,
                        modifier = Modifier.weight(1f)
                    )
                    Spacer(Modifier.width(12.dp))
                    Switch(
                        checked = mesh.findEnabled,
                        onCheckedChange = onSetFindEnabled
                    )
                }
            }
        }

        item { Spacer(Modifier.height(24.dp)) }
    }

    // One-time mandatory owner root key backup dialog
    if (createdOwnerKey != null) {
        OwnerKeyBackupDialog(
            ownerKeyLine = createdOwnerKey!!,
            onCopy = {
                copyToClipboard(context, createdOwnerKey!!)
                onNotify("已复制网络根密钥，请离线妥善保存")
            },
            onDismiss = { createdOwnerKey = null }
        )
    }

    // Join / Receive Share dialog (also triggered by deep-link tsubasa-join:/tsubasa-share:)
    if (showJoinShareDialog) {
        JoinMeshDialog(
            initialLine = joinDialogInitialLine,
            defaultName = defaultMachineName,
            onConfirm = { line, name ->
                onJoinLine(line, name)
                    .onSuccess {
                        showJoinShareDialog = false
                        onNotify(if (MeshText.isShare(line)) "已接收访客分享" else "已加入网格网络")
                    }
                    .onFailure { onNotify("加入失败: ${it.message}") }
            },
            onDismiss = { showJoinShareDialog = false }
        )
    }

    // Invite & Guest Share bottom sheet with pure-Kotlin Canvas QR code
    if (showInviteSheet) {
        InviteAndShareSheet(
            mesh = mesh,
            onDoAsk = onDoAsk,
            onCopy = { text ->
                copyToClipboard(context, text)
                onNotify("已复制到剪贴板")
            },
            onDismiss = { showInviteSheet = false }
        )
    }

    // Remote Peer Inspector bottom sheet
    if (inspectedPeer != null) {
        val livePeer = mesh.peers.firstOrNull { it.id == inspectedPeer!!.id }
            ?: mesh.shares.flatMap { it.peers }.firstOrNull { it.id == inspectedPeer!!.id }
            ?: inspectedPeer!!
        PeerInspectorSheet(
            peer = livePeer,
            mesh = mesh,
            httpClientProvider = httpClientProvider,
            onDoAsk = onDoAsk,
            onNotify = onNotify,
            onDismiss = { inspectedPeer = null }
        )
    }

    if (showLeaveConfirm) {
        AlertDialog(
            onDismissRequest = { showLeaveConfirm = false },
            title = { Text("退出当前网格？", fontWeight = FontWeight.Bold) },
            text = {
                Text("将归档本机配置并断开互通。唯一管理员退出前请先备份 tsubasa-owner: 根密钥。")
            },
            confirmButton = {
                Button(
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                    onClick = {
                        showLeaveConfirm = false
                        onLeaveNetwork(null)
                        onNotify("已退出当前网格")
                    }
                ) { Text("确认退出") }
            },
            dismissButton = {
                TextButton(onClick = { showLeaveConfirm = false }) { Text("取消") }
            }
        )
    }
}

@Composable
private fun MeshOnboardingCard(
    defaultName: String,
    onCreate: (String) -> Unit,
    onJoin: (String, String) -> Unit
) {
    var machineName by remember { mutableStateOf(defaultName) }
    var joinLine by remember { mutableStateOf("") }
    val sanitized = remember(machineName) { MeshCert.sanitizeName(machineName) }

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Card(
            shape = RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        Icons.Rounded.Devices,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary
                    )
                    Spacer(Modifier.width(10.dp))
                    Text("私有网格", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                }

                OutlinedTextField(
                    value = machineName,
                    onValueChange = { machineName = it },
                    label = { Text("本机名称") },
                    supportingText = { Text("$sanitized.internal", fontFamily = FontFamily.Monospace) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                HorizontalDivider()

                OutlinedTextField(
                    value = joinLine,
                    onValueChange = { joinLine = it },
                    label = { Text("粘贴 tsubasa-join: / tsubasa-share: 或 CLI 命令") },
                    minLines = 2,
                    maxLines = 4,
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    modifier = Modifier.fillMaxWidth()
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Button(
                        onClick = { onJoin(MeshText.extractJoinOrShare(joinLine), sanitized) },
                        enabled = MeshText.isJoinOrShare(joinLine),
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Rounded.Link, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(if (MeshText.isShare(joinLine)) "接收分享" else "加入网格")
                    }
                    OutlinedButton(
                        onClick = { onCreate(sanitized) },
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("创建新网格")
                    }
                }
            }
        }
    }
}

@Composable
private fun MeshSummaryCard(
    mesh: MeshSnapshot,
    vpnState: VpnState,
    onInviteClick: () -> Unit,
    onJoinShareClick: () -> Unit,
    onLeaveClick: () -> Unit
) {
    val stateLabel = when (mesh.state) {
        MeshNetworkState.ACTIVE -> "已就绪"
        MeshNetworkState.JOINING -> "正在加入…"
        MeshNetworkState.REVOKED -> "已被移出网络"
        MeshNetworkState.EXPIRED -> "邀请已过期"
        MeshNetworkState.OFF -> "未加入"
    }
    val onlineCount = mesh.peers.count { it.online && !it.isSelf }

    Card(
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(10.dp)
                                .clip(CircleShape)
                                .background(
                                    if (mesh.state == MeshNetworkState.ACTIVE) MaterialTheme.colorScheme.primary
                                    else MaterialTheme.colorScheme.error
                                )
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = "${mesh.selfName}.internal",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                    Text(
                        text = "$stateLabel · ${mesh.selfInsideIp.ifEmpty { "分配中" }} · 在线 $onlineCount · UDP:${mesh.localDoorPort}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    formatLostReason(mesh.selfLost)?.let { reason ->
                        Text(
                            text = reason,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                }
                IconButton(onClick = onLeaveClick) {
                    Icon(Icons.Rounded.DeleteOutline, contentDescription = "退出网格", tint = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FilledTonalButton(
                    onClick = onInviteClick,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.QrCode2, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("邀请 / 分享")
                }
                OutlinedButton(
                    onClick = onJoinShareClick,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.Share, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("接收分享")
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun MeshExitSelectorCard(
    mesh: MeshSnapshot,
    vpnState: VpnState,
    meshOnlyVpn: Boolean,
    onSelectExit: (MeshExitSpec?, Boolean) -> Unit
) {
    val options = remember(mesh.peers, mesh.shares) { mesh.availableExitOptions() }
    val active = mesh.activeExit

    Card(
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.Public, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("网格出口路由", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                }
                val isMeshVpnUp = vpnState == VpnState.CONNECTED && (meshOnlyVpn || active != null)
                TextButton(
                    onClick = { onSelectExit(active, true) }
                ) {
                    Text(if (isMeshVpnUp) "应用/重连" else "启动网格 VPN")
                }
            }

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                FilterChip(
                    selected = active == null,
                    onClick = { onSelectExit(null, vpnState == VpnState.CONNECTED) },
                    label = { Text("Direct (仅内网)") }
                )
                for (opt in options) {
                    FilterChip(
                        selected = active == opt.spec,
                        onClick = { onSelectExit(opt.spec, true) },
                        label = {
                            val rttSuffix = if (opt.rttMs > 0.0) " · ${opt.rttMs.roundToInt()}ms" else ""
                            Text("${opt.label}$rttSuffix")
                        }
                    )
                }
            }

            if (options.isEmpty()) {
                Text(
                    text = "暂无可用出口节点",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun MeshPeerCard(
    peer: MeshPeerSnapshot,
    accent: Color,
    onClick: () -> Unit,
    onCopyAddress: () -> Unit
) {
    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            // Shinkansen railway strip indicator (solid line for direct, branched dot for relayed)
            Canvas(modifier = Modifier.size(width = 18.dp, height = 44.dp)) {
                val cx = if (peer.direct || peer.isSelf) size.width * 0.35f else size.width * 0.72f
                val trackColor = if (peer.online) accent else Color.Gray.copy(alpha = 0.4f)
                drawLine(
                    color = trackColor.copy(alpha = 0.35f),
                    start = Offset(size.width * 0.35f, 0f),
                    end = Offset(size.width * 0.35f, size.height),
                    strokeWidth = 4f
                )
                if (!peer.direct && !peer.isSelf) {
                    drawLine(
                        color = trackColor.copy(alpha = 0.6f),
                        start = Offset(size.width * 0.35f, size.height * 0.2f),
                        end = Offset(cx, size.height * 0.5f),
                        strokeWidth = 3f
                    )
                }
                drawCircle(
                    color = trackColor,
                    radius = if (peer.isSelf) 6.5f else 5.5f,
                    center = Offset(cx, size.height * 0.5f)
                )
            }

            Spacer(Modifier.width(8.dp))

            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        text = peer.fqdn,
                        style = MaterialTheme.typography.bodyLarge,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    if (peer.isSelf) {
                        StatusChip("本机", MaterialTheme.colorScheme.primaryContainer, MaterialTheme.colorScheme.onPrimaryContainer)
                    }
                    if (peer.isExit) {
                        StatusChip("Exit", MaterialTheme.colorScheme.secondaryContainer, MaterialTheme.colorScheme.onSecondaryContainer)
                    }
                    if (peer.isRelay) {
                        StatusChip("Relay", MaterialTheme.colorScheme.surfaceVariant, MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }

                val lostReason = if (!peer.isSelf && !peer.online) formatLostReason(peer.lost) else null
                val statusText = when {
                    peer.isSelf -> "${peer.insideIp} · ${peer.runs}"
                    peer.online && peer.direct -> "${peer.insideIp} · 直连 · ${formatRtt(peer.rttMs)}"
                    peer.online -> "${peer.insideIp} · 经 ${peer.viaRelayName ?: "中继"} · ${formatRtt(peer.rttMs)}"
                    lostReason != null -> "${peer.insideIp} · $lostReason"
                    else -> "${peer.insideIp} · 离线"
                }
                Text(
                    text = statusText,
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = if (lostReason != null) FontFamily.Default else FontFamily.Monospace,
                    color = if (lostReason != null) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )

                if (peer.behind.isNotEmpty()) {
                    Text(
                        text = "子网: ${peer.behind.joinToString(", ")}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            IconButton(onClick = onCopyAddress) {
                Icon(Icons.Rounded.ContentCopy, contentDescription = "复制域名", modifier = Modifier.size(18.dp))
            }
            Icon(
                Icons.Rounded.ChevronRight,
                contentDescription = "查看详情",
                tint = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun StatusChip(text: String, bg: Color, fg: Color) {
    Surface(
        shape = RoundedCornerShape(6.dp),
        color = bg
    ) {
        Text(
            text = text,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
            style = MaterialTheme.typography.labelSmall,
            color = fg,
            fontWeight = FontWeight.Medium
        )
    }
}

@Composable
private fun OwnerKeyBackupDialog(
    ownerKeyLine: String,
    onCopy: () -> Unit,
    onDismiss: () -> Unit
) {
    var confirmed by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = { if (confirmed) onDismiss() },
        icon = { Icon(Icons.Rounded.Key, contentDescription = null) },
        title = { Text("请立即备份网络根密钥", fontWeight = FontWeight.Bold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "仅显示一次且不保存在本机。管理员设备全部丢失时，仅可用此密钥恢复。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = ownerKeyLine,
                        modifier = Modifier.padding(12.dp),
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace
                    )
                }
                OutlinedButton(
                    onClick = onCopy,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("复制根密钥")
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { confirmed = !confirmed },
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Checkbox(checked = confirmed, onCheckedChange = { confirmed = it })
                    Text("我已在其他安全位置妥善保存此密钥", style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {
            Button(onClick = onDismiss, enabled = confirmed) {
                Text("完成")
            }
        }
    )
}

@Composable
private fun JoinMeshDialog(
    initialLine: String,
    defaultName: String,
    onConfirm: (String, String) -> Unit,
    onDismiss: () -> Unit
) {
    var line by remember(initialLine) { mutableStateOf(initialLine) }
    var name by remember { mutableStateOf(defaultName) }
    val cleanName = remember(name) { MeshCert.sanitizeName(name) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (MeshText.isShare(line)) "接收访客分享" else "加入网格网络", fontWeight = FontWeight.Bold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(
                    value = line,
                    onValueChange = { line = it },
                    label = { Text("tsubasa-join: / tsubasa-share: 或 CLI 命令") },
                    minLines = 2,
                    maxLines = 4,
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("本机名称") },
                    supportingText = { Text("$cleanName.internal", fontFamily = FontFamily.Monospace) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            Button(
                onClick = { onConfirm(MeshText.extractJoinOrShare(line), cleanName) },
                enabled = MeshText.isJoinOrShare(line)
            ) { Text("确认加入") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("取消") }
        }
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun InviteAndShareSheet(
    mesh: MeshSnapshot,
    onDoAsk: (MeshAsk) -> Result<MeshAnswer>,
    onCopy: (String) -> Unit,
    onDismiss: () -> Unit
) {
    var tab by remember { mutableIntStateOf(0) } // 0 = Invite, 1 = Guest Share
    var role by remember { mutableStateOf("own") }
    var reverseAt by remember { mutableStateOf("") }
    var shareTarget by remember { mutableStateOf(mesh.peers.firstOrNull { !it.isSelf }?.name ?: mesh.selfName) }
    var shareWhat by remember { mutableStateOf(":8080") }
    var generatedLine by remember { mutableStateOf<String?>(null) }
    var errorMsg by remember { mutableStateOf<String?>(null) }

    val qrMatrix = remember(generatedLine) {
        generatedLine?.let { line ->
            try {
                if (line.toByteArray(Charsets.UTF_8).size <= MeshQrCode.MAX_BYTES) {
                    MeshQrCode.encode(line)
                } else null
            } catch (_: Exception) {
                null
            }
        }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text("邀请设备与访客分享", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(selected = tab == 0, onClick = { tab = 0; generatedLine = null; errorMsg = null }, label = { Text("邀请新设备") })
                FilterChip(selected = tab == 1, onClick = { tab = 1; generatedLine = null; errorMsg = null }, label = { Text("访客限权分享") })
            }

            if (tab == 0) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(selected = role == "own", onClick = { role = "own" }, label = { Text("个人设备 (own)") })
                    FilterChip(selected = role == "server", onClick = { role = "server" }, label = { Text("服务器 (server)") })
                }
                if (role == "server") {
                    OutlinedTextField(
                        value = reverseAt,
                        onValueChange = { reverseAt = it },
                        label = { Text("公网地址 (如 203.0.113.10:15300)") },
                        placeholder = { Text("203.0.113.10:15300") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                Button(
                    onClick = {
                        errorMsg = null
                        val atList = if (role == "server" && reverseAt.isNotBlank()) listOf(reverseAt.trim()) else null
                        onDoAsk(MeshAsk(doAction = "invite", can = role, at = atList))
                            .onSuccess { generatedLine = it.line }
                            .onFailure { errorMsg = it.message }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("生成邀请")
                }
            } else {
                OutlinedTextField(
                    value = shareTarget,
                    onValueChange = { shareTarget = it },
                    label = { Text("被分享节点名称") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = shareWhat,
                    onValueChange = { shareWhat = it },
                    label = { Text("允许目标 (:PORT / udp::PORT / *)") },
                    supportingText = { Text("逗号分隔，* 表示公网出口") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Button(
                    onClick = {
                        errorMsg = null
                        val grants = shareWhat.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                            .map { MeshGiven(shareTarget.trim(), it) }
                        onDoAsk(MeshAsk(doAction = "share", only = grants))
                            .onSuccess { generatedLine = it.line }
                            .onFailure { errorMsg = it.message }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("生成分享")
                }
            }

            if (!errorMsg.isNullOrBlank()) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.errorContainer,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = errorMsg!!,
                        modifier = Modifier.padding(10.dp),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onErrorContainer
                    )
                }
            }

            if (generatedLine != null) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        if (qrMatrix != null) {
                            QrCodeCanvas(
                                matrix = qrMatrix,
                                modifier = Modifier
                                    .size(216.dp)
                                    .clip(RoundedCornerShape(12.dp))
                            )
                            Text(
                                text = "24 小时内单机有效",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Text(
                            text = generatedLine!!,
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            maxLines = 4,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.fillMaxWidth()
                        )
                        val serverCliCmd = "tsubasa-tun mesh join /etc/tsubasa/mesh ${generatedLine!!}"
                        if (tab == 0 && role == "server") {
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = MaterialTheme.colorScheme.surface.copy(alpha = 0.85f),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    text = serverCliCmd,
                                    modifier = Modifier.padding(10.dp),
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                    maxLines = 3,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Button(
                                onClick = { onCopy(generatedLine!!) },
                                modifier = Modifier.weight(1f)
                            ) {
                                Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("复制链接")
                            }
                            if (tab == 0 && role == "server") {
                                OutlinedButton(
                                    onClick = { onCopy(serverCliCmd) },
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Icon(Icons.Rounded.Terminal, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text("复制服务器命令")
                                }
                            }
                        }
                    }
                }
            }

            Spacer(Modifier.height(24.dp))
        }
    }
}

/**
 * Pure-Kotlin Jetpack Compose Canvas QR Code renderer (zero native/ZXing dependencies).
 * Includes standard ISO 18004 4-module white quiet zone for reliable phone camera scanning.
 */
@Composable
fun QrCodeCanvas(
    matrix: MeshQrCode.Matrix,
    modifier: Modifier = Modifier
) {
    val quiet = 4
    val total = matrix.size + 2 * quiet
    Canvas(
        modifier = modifier
            .aspectRatio(1f)
            .background(Color.White)
    ) {
        val cell = minOf(size.width, size.height) / total.toFloat()
        val ox = (size.width - cell * total) / 2f
        val oy = (size.height - cell * total) / 2f
        drawRect(color = Color.White, size = size)
        for (y in 0 until matrix.size) {
            for (x in 0 until matrix.size) {
                if (matrix[x, y]) {
                    drawRect(
                        color = Color.Black,
                        topLeft = Offset(ox + (x + quiet) * cell, oy + (y + quiet) * cell),
                        size = Size(cell + 0.4f, cell + 0.4f)
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun PeerInspectorSheet(
    peer: MeshPeerSnapshot,
    mesh: MeshSnapshot,
    httpClientProvider: () -> MeshHttpClient,
    onDoAsk: (MeshAsk) -> Result<MeshAnswer>,
    onNotify: (String) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var selectedTab by remember { mutableIntStateOf(0) }
    val tabs = listOf("概览", "连接", "日志", "设置与更新", "权限/吊销")

    var loading by remember { mutableStateOf(false) }
    var about by remember { mutableStateOf<RemoteAbout?>(null) }
    var things by remember { mutableStateOf<List<MeshThing>>(emptyList()) }
    var connectionsText by remember { mutableStateOf("") }
    var logsText by remember { mutableStateOf("") }
    var settingsText by remember { mutableStateOf("") }
    var updateInfo by remember { mutableStateOf<RemoteUpdateInfo?>(null) }
    var trialStatus by remember { mutableStateOf<String?>(null) }
    var remoteErr by remember { mutableStateOf<String?>(null) }

    // Revoke cascade preview
    var cascadeList by remember { mutableStateOf<List<MeshMachineRef>?>(null) }
    val staySelected = remember { mutableStateListOf<String>() }
    var ownerKeyInput by remember { mutableStateOf("") }

    fun loadTab(t: Int) {
        if (peer.isSelf || !peer.online) return
        loading = true
        remoteErr = null
        scope.launch {
            try {
                val client = httpClientProvider()
                withContext(Dispatchers.IO) {
                    when (t) {
                        0 -> {
                            about = try { client.getAbout(peer.name) } catch (_: Exception) { null }
                            things = try { client.getThings(peer.name) } catch (_: Exception) { emptyList() }
                        }
                        1 -> {
                            val u = try { client.getUsers(peer.name) } catch (e: Exception) { "users: ${e.message}" }
                            val f = try { client.getFlows(peer.name) } catch (e: Exception) { "flows: ${e.message}" }
                            connectionsText = "=== USERS ===\n$u\n\n=== FLOWS ===\n$f"
                        }
                        2 -> {
                            logsText = client.getLogs(peer.name)
                        }
                        3 -> {
                            settingsText = try { client.getSettings(peer.name) } catch (e: Exception) { "读取失败: ${e.message}" }
                            updateInfo = try { client.checkRemoteUpdate(peer.name) } catch (_: Exception) { null }
                        }
                    }
                }
            } catch (e: Exception) {
                remoteErr = e.message ?: "远端通信失败"
            } finally {
                loading = false
            }
        }
    }

    LaunchedEffect(selectedTab, peer.id) {
        if (selectedTab in 0..3 && !peer.isSelf && peer.online) {
            loadTab(selectedTab)
        }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp)
                .heightIn(min = 380.dp, max = 640.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column {
                    Text(peer.fqdn, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                    val peerLostText = if (!peer.isSelf && !peer.online) formatLostReason(peer.lost) else null
                    Text(
                        text = "${peer.insideIp} · rank #${peer.rank} · ${if (peer.online) (if (peer.direct) "直连" else "经 ${peer.viaRelayName}") else (peerLostText ?: "离线")}",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        color = if (peerLostText != null) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                if (!peer.isSelf && peer.online && selectedTab in 0..3) {
                    IconButton(onClick = { loadTab(selectedTab) }) {
                        Icon(Icons.Rounded.Refresh, contentDescription = "刷新")
                    }
                }
            }

            SecondaryScrollableTabRow(selectedTabIndex = selectedTab, edgePadding = 0.dp) {
                tabs.forEachIndexed { idx, label ->
                    Tab(
                        selected = selectedTab == idx,
                        onClick = { selectedTab = idx },
                        text = { Text(label) }
                    )
                }
            }

            if (loading) {
                Box(modifier = Modifier.fillMaxWidth().padding(24.dp), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator()
                }
            }

            if (!remoteErr.isNullOrBlank()) {
                Surface(shape = RoundedCornerShape(10.dp), color = MaterialTheme.colorScheme.errorContainer) {
                    Text(
                        remoteErr!!,
                        modifier = Modifier.fillMaxWidth().padding(10.dp),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onErrorContainer
                    )
                }
            }

            Column(
                modifier = Modifier
                    .weight(1f)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                when (selectedTab) {
                    0 -> {
                        DetailLine("节点 ID", peer.id, monospace = true)
                        DetailLine("内网 IPv4", peer.insideIp, monospace = true)
                        DetailLine("权限", peer.rights.ifEmpty { "guest" }, monospace = true)
                        DetailLine("签发者", peer.byName)
                        DetailLine("运行程序", about?.let { "${it.program} ${it.version} (${it.system})" } ?: peer.runs.ifEmpty { "未知" })
                        if (peer.behind.isNotEmpty()) DetailLine("背后子网", peer.behind.joinToString(", "), monospace = true)
                        if (peer.at.isNotEmpty()) DetailLine("外部端点", peer.at.joinToString(", "), monospace = true)
                        if (things.isNotEmpty()) {
                            HorizontalDivider()
                            Text("已发现服务 (${things.size})", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                            for (th in things) {
                                Surface(
                                    shape = RoundedCornerShape(12.dp),
                                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable {
                                            val scheme = th.speaks.lowercase()
                                            if (scheme == "http" || scheme == "https") {
                                                try {
                                                    context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("$scheme://${peer.fqdn}:${th.port}")))
                                                } catch (_: Exception) {}
                                            } else {
                                                copyToClipboard(context, "${peer.fqdn}:${th.port}")
                                                onNotify("已复制 ${peer.fqdn}:${th.port}")
                                            }
                                        }
                                ) {
                                    Row(
                                        modifier = Modifier.padding(10.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Column {
                                            Text(
                                                text = th.title.ifBlank { "${th.speaks.uppercase().ifEmpty { "TCP" }} :${th.port}" },
                                                style = MaterialTheme.typography.bodyMedium,
                                                fontWeight = FontWeight.Medium
                                            )
                                            Text(
                                                text = "${peer.fqdn}:${th.port} · ${th.program}",
                                                style = MaterialTheme.typography.bodySmall,
                                                fontFamily = FontFamily.Monospace,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                        Icon(Icons.Rounded.ChevronRight, contentDescription = null)
                                    }
                                }
                            }
                        }
                    }
                    1 -> {
                        if (peer.isSelf) {
                            Text("本机连接统计请查看「运行」页面。", style = MaterialTheme.typography.bodySmall)
                        } else {
                            MonospaceBox(connectionsText.ifBlank { "暂无连接数据" })
                        }
                    }
                    2 -> {
                        if (peer.isSelf) {
                            Text("本机日志请查看「设置 → 诊断日志」。", style = MaterialTheme.typography.bodySmall)
                        } else {
                            MonospaceBox(logsText.ifBlank { "暂无远端日志" })
                        }
                    }
                    3 -> {
                        if (peer.isSelf) {
                            Text(
                                "本机不支持远端更新。",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        } else {
                            Text("远端升级 (60s 自动回滚)", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                            val ui = updateInfo
                            Text(
                                text = if (ui != null && ui.newer) "可升级至 ${ui.release}"
                                else "已是最新${ui?.release?.takeIf { it.isNotEmpty() }?.let { " ($it)" }.orEmpty()}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Button(
                                onClick = {
                                    trialStatus = "正在触发远端 VPS 升级…"
                                    scope.launch {
                                        val res: RemoteTrialResult = withContext(Dispatchers.IO) {
                                            httpClientProvider().triggerRemoteUpdateWithTrial(peer.name) { p ->
                                                trialStatus = p
                                            }
                                        }
                                        trialStatus = res.message
                                        onNotify(res.message)
                                    }
                                },
                                enabled = peer.online && peer.canManage,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Icon(Icons.Rounded.SystemUpdateAlt, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("触发远端 VPS 安全升级")
                            }

                            if (!trialStatus.isNullOrBlank()) {
                                Surface(shape = RoundedCornerShape(10.dp), color = MaterialTheme.colorScheme.primaryContainer) {
                                    Text(
                                        trialStatus!!,
                                        modifier = Modifier.fillMaxWidth().padding(10.dp),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onPrimaryContainer
                                    )
                                }
                            }

                            HorizontalDivider()
                            Text("远端配置 JSON (POST /v1/settings)", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                            OutlinedTextField(
                                value = settingsText,
                                onValueChange = { settingsText = it },
                                minLines = 5,
                                maxLines = 10,
                                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                modifier = Modifier.fillMaxWidth()
                            )
                            OutlinedButton(
                                onClick = {
                                    trialStatus = "正在以 60s 试用模式应用远端配置…"
                                    scope.launch {
                                        val res = withContext(Dispatchers.IO) {
                                            httpClientProvider().applySettingsWithTrial(peer.name, settingsText) { p ->
                                                trialStatus = p
                                            }
                                        }
                                        trialStatus = res.message
                                        onNotify(res.message)
                                    }
                                },
                                enabled = peer.online && peer.canManage && settingsText.isNotBlank(),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text("应用配置 (60s 试用回滚保护)")
                            }
                        }
                    }
                    4 -> {
                        if (peer.shareId != null) {
                            Text("此节点属于他人分享的访客网络，不可在此修改权限。", style = MaterialTheme.typography.bodySmall)
                        } else {
                            OutlinedTextField(
                                value = ownerKeyInput,
                                onValueChange = { ownerKeyInput = it },
                                label = { Text("tsubasa-owner: 根密钥（仅修改更高优先级节点时需要）") },
                                singleLine = true,
                                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                modifier = Modifier.fillMaxWidth()
                            )
                            if (!peer.isSelf) {
                                Button(
                                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                                    onClick = {
                                        if (cascadeList == null) {
                                            onDoAsk(MeshAsk(doAction = "with", who = peer.id))
                                                .onSuccess { ans ->
                                                    cascadeList = ans.with
                                                    staySelected.clear()
                                                    staySelected.addAll(ans.with.map { it.id })
                                                }
                                                .onFailure { onNotify("查询级联影响失败: ${it.message}") }
                                        } else {
                                            onDoAsk(
                                                MeshAsk(
                                                    doAction = "out",
                                                    who = peer.id,
                                                    stay = staySelected.toList(),
                                                    key = ownerKeyInput.trim()
                                                )
                                            ).onSuccess {
                                                onNotify("已吊销节点 ${peer.name}")
                                                onDismiss()
                                            }.onFailure {
                                                onNotify("吊销失败: ${it.message}")
                                            }
                                        }
                                    },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text(if (cascadeList == null) "吊销并移出网格…" else "确认吊销 ${peer.name}")
                                }

                                val affected = cascadeList
                                if (affected != null) {
                                    if (affected.isEmpty()) {
                                        Text("没有其他节点仅依赖此节点签发。再次点击确认按钮即可吊销。", style = MaterialTheme.typography.bodySmall)
                                    } else {
                                        Text(
                                            "以下节点由 ${peer.name} 签发，勾选保留将由本机重新签发：",
                                            style = MaterialTheme.typography.bodySmall,
                                            fontWeight = FontWeight.Medium
                                        )
                                        for (m in affected) {
                                            val checked = staySelected.contains(m.id)
                                            Row(
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .clickable {
                                                        if (checked) staySelected.remove(m.id) else staySelected.add(m.id)
                                                    },
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Checkbox(
                                                    checked = checked,
                                                    onCheckedChange = { c ->
                                                        if (c) staySelected.add(m.id) else staySelected.remove(m.id)
                                                    }
                                                )
                                                Text("${m.name}.internal (保留)", style = MaterialTheme.typography.bodySmall)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Spacer(Modifier.height(20.dp))
            }
        }
    }
}

@Composable
private fun DetailLine(label: String, value: String, monospace: Boolean = false) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.width(12.dp))
        Text(
            value,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = if (monospace) FontFamily.Monospace else FontFamily.Default,
            fontWeight = FontWeight.Medium,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun MonospaceBox(text: String) {
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
        modifier = Modifier.fillMaxWidth()
    ) {
        Text(
            text = text,
            modifier = Modifier.padding(12.dp),
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FontFamily.Monospace
        )
    }
}

private fun formatLostReason(lost: String?): String? = when (lost) {
    MeshRuntime.LOST_NET -> "网络或 UDP 受阻"
    MeshRuntime.LOST_ROUTERS -> "对称 NAT，需 IPv6 或服务器中继"
    MeshRuntime.LOST_OTHER -> "对方未在线"
    else -> null
}

private fun formatRtt(ms: Double): String =
    if (ms <= 0.0) "-- ms" else "${ms.roundToInt()} ms"

private fun formatExpiry(ms: Long): String =
    SimpleDateFormat("MM-dd HH:mm", Locale.US).format(Date(ms))

private fun copyToClipboard(context: Context, text: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
    cm.setPrimaryClip(ClipData.newPlainText("Yamabiko Mesh", text))
}
