<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner.svg" />
  <img alt="Yamabiko — 面向 tsubasa v313.05 的全平台原生客户端与去中心化 Mesh 组网栈" src="docs/assets/banner.svg" width="100%" />
</picture>

<br />

**面向 [`tsubasa`](https://github.com/AFK-in-RL/tsubasa) Wire Protocol v2（`313.05-yamabiko`）的全平台原生客户端（macOS · iOS · Android · Windows）、去中心化 `*.internal` Mesh 与加固 Linux 节点部署工具集。**

*Swift + C NEON/PMULL SIMD · Kotlin/JVM · Rust + GPUI —— 客户端零 Go 运行时 · 零 Electron / WebView · 零内置节点*

<p>
  <a href="https://github.com/theslugger/yamabiko-slugger/releases/latest"><img src="https://img.shields.io/github/v/release/theslugger/yamabiko-slugger?style=flat-square&color=008803&label=Release" alt="Latest Release" /></a>
  <a href="https://github.com/theslugger/yamabiko-slugger/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/theslugger/yamabiko-slugger/ci.yml?branch=main&style=flat-square&label=CI" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/Platforms-macOS%20%C2%B7%20iOS%20%C2%B7%20Android%20%C2%B7%20Windows%20%C2%B7%20Linux-0071E3?style=flat-square" alt="Platforms" />
  <img src="https://img.shields.io/badge/Protocol-tsubasa%20v313.05-00866B?style=flat-square" alt="Protocol tsubasa v313.05" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-6A3D9A?style=flat-square" alt="PolyForm Noncommercial 1.0.0" /></a>
</p>

<p>
  <a href="README.md"><img src="https://img.shields.io/badge/Language-English-334155?style=flat-square" alt="English" /></a>
  <a href="README.zh-CN.md"><img src="https://img.shields.io/badge/%E8%AF%AD%E8%A8%80-%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-0F172A?style=flat-square" alt="简体中文" /></a>
</p>

[核心特性](#核心特性) · [架构总览](#架构总览) · [一键部署服务端](#一键部署服务端) · [四端安装与 Mesh](#四端客户端与-mesh-快速上手) · [与上游对比](#与上游项目对比) · [源码构建](#从源码构建) · [许可证](#上游致谢与许可证)

</div>

---

> [!IMPORTANT]
> **独立非官方原生客户端** — `theslugger/yamabiko-slugger` 实现了 [`AFK-in-RL/tsubasa`](https://github.com/AFK-in-RL/tsubasa) **Wire Protocol v2（`min=2, max=2`）**，灵感来自 [`AFK-in-RL/yamabiko`](https://github.com/AFK-in-RL/yamabiko)。本项目**与 `AFK-in-RL` 无隶属、维护或背书关系**，采用 **PolyForm Noncommercial License 1.0.0**（非商业源码可用）发布。

---

## 核心特性

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>⚡ 三语言原生协议核（零 Go / 零 Electron）</strong><br />
      采用 <strong>Swift + C ARMv8 <code>PMULL+EOR3</code> SIMD</strong>（Apple）、<strong>纯 Kotlin/JVM</strong>（Android，零 NDK）与 <strong>Rust + GPUI</strong>（Windows）独立实现协议与 Mesh 引擎，每次 CI 均通过 Go <code>v313.05</code> 实测互通校验。
    </td>
    <td width="50%" valign="top">
      <strong>📱 &lt;15 MiB iOS 内存工程预算</strong><br />
      针对 iOS <code>NEPacketTunnelProvider</code> 严格的 50 MiB Jetsam 红线深度裁剪（<code>recvCap &le; 14 MiB</code>、有界流与 Mesh 缓冲、60 秒空闲回收、0 Hz 空闲静默），高丢包高延迟下依然稳定跑满 200+ Mbps。
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>🔐 <code>v313.05</code> 1-RTT 后量子 + <code>CapAlong</code> 流式 FEC + 24h <code>CapWaits</code></strong><br />
      内置 FIPS 203 <strong>ML-KEM-768 + X25519</strong> 1-RTT <code>InPieces</code> 握手、连续滑动窗口流式 UDP FEC（<code>CapAlong</code>）、紧凑 <code>Cap312</code> 多路径条带化、24 小时空闲保持（<code>CapWaits</code> / <code>KeepOver</code>）与 <code>CapBack</code> 0-RTT 瞬间恢复。
    </td>
    <td width="50%" valign="top">
      <strong>🎭 多伪装单端口自动识别 + 三栈回落</strong><br />
      单台服务端 <code>:15300</code> 端口同时自动识别 Chrome 159 <code>look=quic</code>、<code>look=tls</code>、<code>obfs=tls</code>、UDP 明文与标准 <strong>TCP/TLS + 有界 HTTPS 伪装</strong>，并可选叠加内核 Fake-TCP，保障沙盒 iOS 与非 Root Android 在 UDP 受阻网络下稳定连通。
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>🕸️ 去中心化原生 Mesh（<code>*.internal</code> 与 <code>Machines</code> 界面）</strong><br />
      与 Go <code>v313.05</code> 逐比特兼容的 Mesh CRDT、Ed25519 证书与成对 X25519 密钥、只读 BitTorrent DHT 节点发现、严格单跳盲中继、作用域 <code>*.internal</code> DNS、二维码邀请/分享、<code>NAME.internal</code> / <code>BY&gt;NAME.internal</code> 出口及带 60 秒 <code>tryAfar</code> 回滚的远端 Linux 节点管理。
    </td>
    <td width="50%" valign="top">
      <strong>🛡️ 0.2 秒不断流热升级与泛洪防护</strong><br />
      通过 <code>systemctl reload</code>（<code>anew</code> + <code>Hold()</code>/<code>GoOn()</code>）实现约 0.2 秒无感二进制热切换，配合 <code>nftables</code> <code>-firewall</code> 泛洪防护、<code>inet tsubasa_hop</code>（priority <code>-92</code>）与 <code>stranger</code> 陌生源限速。
    </td>
  </tr>
</table>

---

## 架构总览

```mermaid
flowchart LR
    subgraph Clients["四端原生客户端 (零 Go / 零 Electron)"]
        MAC["macOS 14+ · SwiftUI · utun · Root Fake-TCP"]
        IOS["iOS 17+ · SwiftUI · NEPacketTunnel (15 MiB 预算内)"]
        AND["Android 8+ · Compose M3 · 纯 Kotlin VpnService"]
        WIN["Windows 10/11 · Rust GPUI · WinTun / WinDivert*"]
    end

    subgraph Transports["单服务端自动识别四类通道"]
        T1["UDP :15000-15999 转 :15300 · look=quic / obfs / 明文 · 1-RTT PQ + CapAlong FEC"]
        T2["TCP :15300 并发自动识别 · Chrome 159 look=tls + 标准 TCP/TLS + HTTPS 伪装"]
        T3["TCP :15301 可选 Fake-TCP · 内核 TCP_REPAIR (macOS Root / WinDivert*)"]
        T4["Mesh UDP Door · 直连打洞 / 严格单跳盲中继 · 只读 DHT 节点发现"]
    end

    subgraph Server["Linux 服务端与私有 Mesh"]
        SRV["tsubasa-tun 313.05-yamabiko · 0.2s 热重载 · nftables 泛洪防护"]
        MESH["*.internal 私有 Mesh · 作用域 DNS · Machines 界面 · 直连与单跳出口"]
    end

    MAC <--> T1
    IOS <--> T1
    AND <--> T1
    WIN <--> T1

    MAC <--> T2
    IOS <--> T2
    AND <--> T2
    WIN <--> T2

    MAC -.-> T3
    WIN -.-> T3

    MAC <--> T4
    IOS <--> T4
    AND <--> T4
    WIN <--> T4

    T1 <--> SRV
    T2 <--> SRV
    T3 <--> SRV
    T4 <--> MESH
    SRV <-.-> MESH
```

*\*Windows Fake-TCP 为可选能力，运行期动态加载用户自备的官方 WHQL 签名 WinDivert 2.2+（绝不内置）。*

---

## 一键部署服务端

在任意 Linux VPS（Debian 12/13、Ubuntu 22.04/24.04、Rocky/Alma 9，`amd64` 或 `arm64`）上复制粘贴一条命令即可部署 **`313.05-yamabiko`**：

```bash
curl -fsSL https://raw.githubusercontent.com/theslugger/yamabiko-slugger/main/scripts/install-node.sh -o yamabiko-node-install.sh && chmod +x yamabiko-node-install.sh && sudo ./yamabiko-node-install.sh
```

> [!TIP]
> **`:15300` 端口零配置并发自动识别**
> 默认 `--look auto` 模式下，单个 `tsubasa-tun` 进程在 **UDP `15000-15999 → :15300`** 与 **TCP `:15300`** 上同时自动识别并服务 **Chrome 159 `look=quic`**、**Chrome 159 `look=tls`**、**`obfs=tls`**、**UDP 明文**以及**标准 `TCP/TLS`（含非客户端 HTTPS 主动探测伪装）** —— 默认采用非 Cloudflare、支持 TLS 1.3 + HTTP/3（`X25519MLKEM768`）的合规伪装 SNI **`www.fastly.com`**（`www.fastly.com:443`）。

### 常用部署组合

```bash
# 1. 免证书 Chrome 159 QUIC/TLS 1.3 拟态（默认伪装 SNI：www.fastly.com）
sudo ./yamabiko-node-install.sh --look quic --sni www.fastly.com --name MyNode

# 2. 三栈同服 + 原生 Mesh 组网（UDP + TCP/TLS 自动识别 + Fake-TCP + Mesh + 泛洪防护）
sudo ./yamabiko-node-install.sh --look auto --sni www.fastly.com --faketcp-port 15301 --mesh /etc/tsubasa/mesh --mesh-new --name MyNode

# 3. 自有域名 Let's Encrypt 证书（严格外层 SNI 校验 + 有界 HTTPS 伪装）
sudo ./yamabiko-node-install.sh --domain vpn.example.com --name MyNode
```

### 核心参数速查表

| 参数 | 默认值 / 示例 | 说明 |
|---|---|---|
| `--sni <域名>` | `www.fastly.com` | 设置伪装 SNI 域名（同时作为自签证书 CN 及 `--look-site <域名>:443` 快捷方式）。默认选用非 Cloudflare Fastly 站点，已实测支持 TLS 1.3 + HTTP/3 `X25519MLKEM768`。 |
| `--look <模式>` | `auto`（`auto` \| `quic` \| `none`） | `auto` 在 `:15300` 同端口同时兼容 `look=quic`、`look=tls`、`obfs=tls`、标准 `TCP/TLS` 与 HTTPS 伪装；`quic` 跳过本地证书，将主动探测转发至 `--look-site`（`www.fastly.com:443`）。 |
| `--faketcp-port <端口\|段>` | 关闭（如 `15301` 或 `15400-15463`） | 在同一 TUN 上叠加内核态 Fake-TCP（支持单端口或 ≤64 端口连续范围，须与 `:15300` 不重叠）。 |
| `--mesh <目录>` | 关闭（如 `/etc/tsubasa/mesh`） | 在 VPS 上启用原生 Mesh；首次配合 `--mesh-new`（仅打印一次 `tsubasa-owner:` 根密钥）或通过 `TSUBASA_MESH_JOIN=...` 加入，并支持 `--out NAME` 出口。 |
| `--upgrade` | — | 同代 Wire v2 无损升级；已在 `>=313.05` 且启动参数未变时自动走 **0.2 秒 `systemctl reload`** 不断流热切换。 |
| `--status` | — | 查看服务健康、`/v1/users` 与 `/v1/flows` 统计、`nftables` 泛洪防护与端口跳跃计数、Mesh 节点及近期日志。 |
| `--uninstall` | — | 完整卸载 systemd 服务、`nftables`/UFW 规则、配置文件与脚本创建的 `zram`/swap。 |

> 云安全组需放行：**UDP `15000-15999`**、**TCP `15300`**；按需放行 **TCP `15301`**（启用 `--faketcp-port` 时）与 **TCP `80`**（仅 `--domain` 申请 Let's Encrypt 证书时）。完整服务端指南：**[docs/server-setup-guide.md](docs/server-setup-guide.md)**（[English Guide](docs/server-setup.md)）。

---

## 四端客户端与 Mesh 快速上手

前往 **[GitHub Releases（`releases/latest`）](https://github.com/theslugger/yamabiko-slugger/releases/latest)** 下载对应平台安装包，导入部署脚本生成的 `tsubasa://` 分享链接即可一键连接。

### 四端安装与能力矩阵

| 平台 | 发布产物 | 系统与技术栈 | 安装与使用要点 |
|---|---|---|---|
| **macOS** | `Yamabiko-macOS-v3.4.1-arm64.dmg` | macOS `14.0+`（`arm64` / `x86_64`）· SwiftUI + `MenuBarExtra` + `YamabikoDaemon` + C NEON/PMULL | 拖入 `/Applications`。若 Ad-Hoc 签名触发 Gatekeeper 警告，首次执行 `xattr -cr /Applications/Yamabiko.app`。支持代理、TUN、Root Fake-TCP（`SOCK_RAW` + BPF + 引用计数 `pf` 锚点）与 `/etc/resolver/internal` Mesh。 |
| **Windows** | `Yamabiko-Windows-v3.4.1-x64-Setup.exe`<br />`Yamabiko-Windows-v3.4.1-x64-Portable.zip` | Windows `10 / 11 / Server`（`x64`）· Rust + `gpui` + `yamabiko-daemon` + `YamabikoService` | 内置官方 WHQL 签名 `wintun.dll` 0.14.1（SHA-256 校验）与 NRPT `.internal` Mesh DNS。**WinDivert 不内置说明**：可选 Fake-TCP 仅动态加载用户自备的官方 WHQL 签名 **WinDivert 2.2+**（将 `WinDivert.dll` + `WinDivert64.sys` 放在 `yamabiko-daemon.exe` 同目录；因 LGPLv3/GPLv2 许可绝不内置）。*反作弊提示：游玩 Vanguard、BattlEye、EAC、ACE 等内核反作弊游戏时请关闭 Fake-TCP。* |
| **Android** | `Yamabiko-Android-v3.4.1.apk` | Android `8.0+`（`API 26–35`）· 纯 Kotlin/JVM + Jetpack Compose M3 + `VpnService` | 正式签名 Release APK，零 NDK/CGO，支持快捷开关磁贴、分应用绕过、`tsubasa://` 深度链接导入确认弹窗与 `addSearchDomain("internal")` Mesh。非 Root 沙盒自动使用 Chrome 159 `look=quic` / `look=tls` + `TCP/TLS` 回落。 |
| **iOS** | `Yamabiko-iOS-v3.4.1-unsigned.ipa` | iOS `17.0+`（`arm64`）· SwiftUI + `NEPacketTunnelProvider` + C NEON/PMULL（`<15 MiB`） | **TrollStore（巨魔）**：直接安装即可，打包已写入 `packet-tunnel-provider` 与 `TROLLTROLL` IPC 权限（实时速率、日志与控制通信开箱即用）。**付费证书自签（Feather / ESign / Sideloadly / Xcode）**：同时签名 `Yamabiko.app`（`<your.id>`）与 `PlugIns/PacketTunnel.appex`（`<your.id>.tunnel`）并启用 `Network Extensions (packet-tunnel-provider)`（运行期自动推导扩展 ID，无需硬编码 App Group）。*免费 7 天个人 Apple ID 无法签发网络扩展权限。* |

*\*当前四端界面均为简体中文（`zh_CN`）；欢迎贡献英文及其他语言本地化 PR（见 [CONTRIBUTING.md](CONTRIBUTING.md)）。*

### 3 步玩转 `Machines` 原生 Mesh

1. **创建网络（Create）** — 在任意客户端打开 **`机器（Machines）`** 标签页（或在 Linux VPS 执行 `--mesh /etc/tsubasa/mesh --mesh-new`）初始化去中心化 Mesh，并离线妥善保存仅展示一次的 **`tsubasa-owner:`** 根密钥。
2. **扫码加入 / 分享（Join / Share QR）** — 生成 24 小时单机邀请（`tsubasa-join:`）或受限访客分享（`tsubasa-share:`，上限 2 中继）的二维码或口令，在其余 iOS / macOS / Android / Windows / Linux 设备扫码导入。
3. **直连与出口切换（`NAME.internal`）** — 直接通过 `设备名.internal` 互访（仅作用域解析，不劫持全局 DNS），通过远端管理面板配合 60 秒 `tryAfar` 自动回滚安全维护 Linux 节点，或随时切换 `NAME.internal` / 单跳 `BY>NAME.internal` 作为外网出口。

---

## 与上游项目对比

我们衷心致敬 [`AFK-in-RL/tsubasa`](https://github.com/AFK-in-RL/tsubasa) 与 [`AFK-in-RL/yamabiko`](https://github.com/AFK-in-RL/yamabiko) 的开创性工作。所有核心线协议与算法突破均源于上游；本独立分支专注于四端原生客户端工程、移动端极端内存约束与开箱即用的服务端运维体验：

| 维度 | 上游原版（`AFK-in-RL/tsubasa` & `AFK-in-RL/yamabiko`） | 本原生分支（`theslugger/yamabiko-slugger`） |
|---|---|---|
| **协议与密码学核心** | **原创发明** `tsubasa` Wire v2（`v313.05`）、1-RTT ML-KEM-768 后量子、`CapAlong` 流式 FEC、`CapWaits`、Chrome 159 拟态、内核 Fake-TCP、Mesh CRDT/DHT 与 0.2s `anew` 热重载。 | 严格逐比特对齐上游 `v313.05`（`14fe23b`）；核心传输协议演进归属上游。 |
| **客户端运行时与界面** | 参考 Go 守护进程与上游原版 Apple/Web 界面灵感。 | **客户端零 Go 运行时**：全原生 **SwiftUI**（macOS/iOS）、**Jetpack Compose M3**（Android）与 **Rust + GPUI**（Windows），全端标配原生 `Machines` Mesh 界面与二维码。 |
| **iOS 内存工程** | Go 运行时内存占用难以长期稳定运行于 iOS 50 MiB `NEPacketTunnelProvider` Jetsam 红线内。 | 专为 iOS 打造的 **Swift + C NEON/`PMULL+EOR3`** 原生核心，高丢包负载下仍严控在 **`<15 MiB`** 预算内。 |
| **UDP 受阻移动回落** | 上游 `v312.25+`/`v313.05` 移除了 `-tcp-listen`（仅保留 UDP 与 Fake-TCP）。 | **保留三栈 TCP/TLS** 并在 `:15300` 上实现 `look=tls` + `TCP/TLS` + HTTPS 伪装并发自动识别，确保沙盒 iOS 与非 Root Android 在禁 UDP 环境下稳定回落。 |
| **分流与一键运维** | 通用三层/流 VPN 与命令行参数。 | 内置 MIT 中国 IPv4 分流基线（`gaoyifan/china-operator-ip`）、`noHTTP3` 主动拒绝、严格隐私 DNS 与加固一键部署脚本 `scripts/install-node.sh`。 |

---

## 定位边界、工程权衡与已知限制

<details>
<summary><strong>点击展开完整工程透明说明（中国 IPv4 分流覆盖率、DNS 隐私、Fake-TCP 与未移植特性）</strong></summary>

1. **轻量专用单节点 + 原生 Mesh 客户端（非 Clash / sing-box / Surge）**：
   - 专注 `tsubasa` Wire v2 与原生 Mesh，不支持 VMess/VLESS/Trojan/Shadowsocks、策略组、链式代理或脚本规则引擎。
2. **中国 IPv4 分流基线与移动端路由表上限**：
   - 内置基线取自 [`gaoyifan/china-operator-ip`](https://github.com/gaoyifan/china-operator-ip)（`china.txt`，**MIT 许可**，`2026-12-24`）：**4,111** 条聚合 CIDR（覆盖 **285,107,711** 个 IPv4）。
   - **macOS TUN 与 Windows WinTun（`<= /32`）**：`4,111 / 4,111` 条 CIDR（**100%** 系统路由表直连绕过）。
   - **iOS（`<= /18`）**：`1,102 / 4,111` 条 CIDR（**98.16%** IP 直连绕过；其余 1.84% 安全走 TUN）。
   - **Android 13+ / API 33+（`<= /19`）**：`1,355 / 4,111` 条 CIDR（**98.89%** `excludeRoute` 绕过；可配合分应用绕过）。
   - **Android 8–12 / API 26–32（`<= /17`）**：`932 / 4,111` 条 CIDR（**97.19%** 绕过）。
   - 运行期自动更新强制校验前缀边界（拒绝 `< /8`、默认路由及 RFC 1918/回环/链路本地/CGNAT）。
3. **有状态用户态 TCP 桥接与 `noHTTP3` 抑制**：
   - `LocalTCPBridge` 将 TUN TCP 流终结并转为原生 `TsubasaStream`（移动端维持 Jetsam 安全上限，桌面端最高 4,096 并发流）。
   - 默认抑制 `AAAA`（28）/ `SVCB`（64）/ `HTTPS`（65）查询并对出站 UDP:443 QUIC Initial 回复无状态 RFC 9000 版本协商（`0x1a2a3a4a`，`noHTTP3`），让网页稳定走端到端 BBR 流（可在设置中开启 **“允许 HTTP/3”**）。
   - 仅 IPv4 出口（`Refuser6` 瞬时拒绝 IPv6）+ 三层 `linkOnly` 组播/广播过滤。
4. **规则模式 DNS 隐私与局域网说明**：
   - **261 个直连中国后缀**走国内 DNS（`223.5.5.5` / `119.29.29.29`）；**61 个精选海外代理后缀**直走加密隧道 DNS（`1.1.1.1`）。
   - 如需未收录域名**零国内 DNS 查询**，请开启**严格隐私 DNS** 或使用**全局模式**。
   - TUN 规则模式过滤 RFC 1918 应答（多级企业内网域名不经路由器 DHCP DNS 解析；Mesh `*.internal` 独立作用域解析）。
5. **传输与上游兼容说明**：
   - 直连**上游原版 `AFK-in-RL/tsubasa v313.05`**（无本项目 TCP/TLS 叠加层）时，请使用 `transport=udp`、`faketcp` 或 `faketcp-auto`。
   - 传统 `-obfs` 模式下配置 `sni`（`--domain` / CA 证书）强制校验外层证书链与主机名（`insecure=1` 不会绕过）；自签模式留空 `sni` 时跳过外层 CA 校验（内层仍由 X25519 + ML-KEM-768 + PSK 保护），生产环境推荐 `--look auto`/`--look quic` 或 `--domain`。
   - **Fake-TCP 边界**：支持 Linux 服务端、macOS Root TUN 守护进程与 Windows 管理员服务（需用户自备 WinDivert 2.2+ —— *可能与内核游戏反作弊冲突*）。沙盒 iOS 与非 Root Android 自动回落至 UDP（`look=quic`）/ TCP（`look=tls` 或 `TCP/TLS`）。
   - **暂未移植的上游特性**：多跳中继链（`CapCarry` / `CapHops`，`via=`）、HTTP/Base64 订阅自动拉取与 IPv6 出口 TUN。

</details>

---

## 从源码构建

<details>
<summary><strong>仓库目录结构与各平台编译命令（Go · Swift · Xcode · Gradle · Rust）</strong></summary>

```text
yamabiko-slugger/
├── packages/
│   ├── TsubasaCore/          # Swift + C ARMv8 NEON/PMULL+EOR3 Wire v2 与 Mesh 核心（iOS + macOS）
│   └── YamabikoShared/       # NodeConfig、tsubasa:// 编解码、新干线主题、评分卡
├── ios/                      # SwiftUI iOS App + NEPacketTunnelProvider（XcodeGen project.yml）
├── macos/                    # SwiftUI macOS App + MenuBarExtra + YamabikoDaemon + build.sh
├── android/
│   ├── tsubasa-core/         # 纯 Kotlin/JVM Wire v2 与 Mesh 引擎 + Go 实测互通测试
│   └── app/                  # Jetpack Compose M3 Android App + VpnService + 快捷磁贴
├── windows/
│   ├── crates/tsubasa-core/  # 纯 Rust Wire v2 与 Mesh 引擎 + Go 实测互通测试
│   ├── crates/yamabiko-daemon/ # Windows 代理/WinTun/WinDivert 守护进程 + YamabikoService SCM
│   ├── crates/yamabiko-app/  # Rust + GPUI 原生桌面界面
│   └── installer/yamabiko.iss  # Inno Setup 6 x64 安装包
├── third_party/tsubasa/      # 内置 AFK-in-RL/tsubasa（313.05-yamabiko）+ TCP/TLS 叠加层
├── scripts/
│   ├── install-node.sh       # 加固版 Linux VPS 一键部署脚本
│   └── update-rules.py       # MIT 中国 IPv4 分流规则生成器
└── docs/
    ├── server-setup-guide.md # 自建 Linux VPS 部署指南（简体中文）
    ├── server-setup.md       # 自建 Linux VPS 部署指南（English）
    └── assets/               # 浅色 / 深色自适应 SVG 顶部横幅
```

```bash
git clone https://github.com/theslugger/yamabiko-slugger.git
cd yamabiko-slugger
```

- **Linux 服务端（`Go 1.27.5+`）**：
  ```bash
  cd third_party/tsubasa && go test -count=1 ./...
  GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOTOOLCHAIN=local \
    go build -trimpath -ldflags "-s -w" -o tsubasa-tun ./cmd/tsubasa-tun
  ```
- **macOS（`macOS 14+`、`Swift 5.10+`、`Go 1.27.5+`）**：
  ```bash
  (cd packages/TsubasaCore && swift run -c release TsubasaVerify)
  ./macos/build.sh            # 生成 macos/dist/Yamabiko-macOS-v3.4.1-<arch>.dmg
  ```
- **iOS（`Xcode 16+`、`xcodegen`）**：
  ```bash
  brew install xcodegen
  (cd ios && xcodegen generate --spec project.yml)
  open ios/Yamabiko.xcodeproj # 可创建未跟踪的 ios/Local.xcconfig 配置个人签名
  ```
- **Android（`JDK 17`、`Android SDK 35`、`Go 1.27.5+`）**：
  ```bash
  cd android && ./gradlew :tsubasa-core:test :app:assembleDebug
  ```
- **Windows（`Windows 10/11 x64`、`Rust stable MSVC`、`Go 1.27.5+`）**：
  ```powershell
  cd windows
  cargo test --locked -p tsubasa-core
  cargo test --locked -p yamabiko-daemon
  cargo build --release --workspace
  ```
  便携运行时，从 [wintun.net](https://www.wintun.net/) 获取官方 WHQL 签名 `wintun.dll` 0.14.1（`amd64`）与 `WINTUN-LICENSE.txt`，并同根目录 `LICENSE`、`NOTICE`、`THIRD_PARTY_NOTICES.md` 一并放入可执行文件同目录（详见 [.github/workflows/build-windows.yml](.github/workflows/build-windows.yml)）。

</details>

---

## 上游致谢与许可证

### 上游致谢与免责声明
- **核心协议与参考 Go 服务端**：核心协议设计、线协议格式、拥塞控制、FEC/HARQ/Mesh 算法与 `third_party/tsubasa/` 下的参考 Go 服务端版权均归 **[AFK-in-RL](https://github.com/AFK-in-RL)**（Copyright 2026）所有。
- **原生客户端引擎**：`packages/TsubasaCore/`（Swift + C SIMD）、`android/tsubasa-core/`（Kotlin）与 `windows/crates/tsubasa-core/`（Rust）均为 `AFK-in-RL/tsubasa` 的衍生原生移植实现。
- **复用 Apple 图标素材**：`macos/Assets/{logo.png,logo-night.png,mark.png}` 及 `ios/Resources/Assets.xcassets/AppIcon.appiconset/AppIcon.png` 复用了 [`AFK-in-RL/yamabiko`](https://github.com/AFK-in-RL/yamabiko) 的图标素材（Copyright 2026 AFK-in-RL，基于 PolyForm Noncommercial License 1.0.0），其收录不代表隶属、赞助或背书。

### 许可证
本仓库采用 **[PolyForm Noncommercial License 1.0.0](LICENSE)**（`PolyForm-Noncommercial-1.0.0`）发布 —— 这是**非商业源码可用（source-available）**许可，**并非** OSI 认证的开源许可证。

- **允许范围**：个人学习、研究、业余项目及许可证界定的教育机构、慈善机构、公共研究机构与政府机构的非商业使用、修改与再分发。
- **商业用途需另行授权**：任何商业用途（含企业内部商用或收费 VPN/代理服务）均须向原版权方 [AFK-in-RL/tsubasa](https://github.com/AFK-in-RL/tsubasa) 单独申请商业授权。
- **强制保留声明**：所有源码与二进制再分发均必须保留 [LICENSE](LICENSE)（或其 URL）以及 [NOTICE](NOTICE) 中的逐字声明：
  > `Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)`

第三方库、驱动（含 WireGuard LLC 基于 Wintun Prebuilt Binaries License 发布的 `wintun.dll`）与数据集（`gaoyifan/china-operator-ip`，MIT）受其各自许可证约束，详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

---

## 安全报告与参与贡献

- **安全漏洞披露**：请勿公开提交安全 Issue，详见 [SECURITY.md](SECURITY.md) 通过 GitHub Security Advisories 私密上报。
- **参与贡献**：详见 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)。核心传输协议相关改动请提交至上游 [AFK-in-RL/tsubasa](https://github.com/AFK-in-RL/tsubasa)。
- **版本变更记录**：详见 [CHANGELOG.md](CHANGELOG.md)。
