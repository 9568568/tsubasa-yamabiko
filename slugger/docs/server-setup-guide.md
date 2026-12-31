# Yamabiko / Tsubasa 自建节点部署指南

> [English Version (docs/server-setup.md)](server-setup.md) · [返回 README](../README.zh-CN.md)
>
> **适用对象**：使用 **Yamabiko `v3.5.8`**（iOS / macOS / Android / Windows 独立非官方多平台原生客户端），希望在自有 Linux VPS 上部署 **`tsubasa-tun` `314.03-yamabiko`（Wire Protocol v2）** 服务端节点的用户 —— 默认全功能一键部署（默认导出 QUIC 拟态链接 + UDP 跳跃 + TCP `:15300` 自动识别 + Fake-TCP 自动选端口 + `--host` 域名链接 + `-firewall`），同时内置中文交互菜单（`yamabiko-node`）与 AI Agent 无头 `--yes`/`--apply`/`--json` 模式。
>
> **上游致谢与非商业许可声明**：服务端核心源自 [AFK-in-RL/tsubasa](https://github.com/AFK-in-RL/tsubasa)（`v314.03`，提交 `9d26211`），采用 **PolyForm Noncommercial License 1.0.0**（源码可用，**非** OSI 开源许可，禁止未经上游授权的任何商业用途）。本仓库为独立非官方客户端与配套部署脚本，与 `AFK-in-RL` 无隶属或背书关系。部署脚本会将上游许可与声明安装至 `/usr/local/share/doc/tsubasa/{LICENSE,NOTICE}`。

---

## 协议基线：Wire Protocol v2（`314.03-yamabiko`）

> [!IMPORTANT]
> **Yamabiko Wire v2 全端客户端严格校验 Wire Protocol v2（`min=2, max=2`），不再兼容旧版 Wire Protocol v1（`v1.0.0-rc.*` / `1.2.x` / `30x`）服务端。**
>
> - **全新部署**：直接运行一键脚本即可安装 **`314.03-yamabiko`**（Wire Protocol v2），并默认导出 **`look=quic&hello=browser`** 链接。
> - **从 `>=313.05` 同代节点升级**：执行 `sudo yamabiko-node --upgrade` —— 若启动参数与 systemd 单元未变，脚本自动走 **约 0.2 秒不断流 `systemctl reload`**（`anew` + `Hold()`/`GoOn()`）无感热切换。
> - **从 Wire v1 旧节点跨代升级**：`--upgrade` 内置跨代安全拦截以防误断旧客户端。请确认四端已同步更新后，显式附加 `--allow-protocol-upgrade`：
>   ```bash
>   sudo ./yamabiko-node-install.sh --upgrade --allow-protocol-upgrade
>   ```

### `314.03-yamabiko` 核心能力
- **上游 `AFK-in-RL/tsubasa v314.03` Wire v2 引擎**：`ports=` 多端口故障切换与监听、云元数据 SSRF 拦截（`hostsOwn`）、`lastNumber = 2^62 - 1` 包序号安全上限、`PR #90–#98` 流与 FEC 修复、`CapCredit`（bit 28）会话内主动 QUIC 拟态流续租（`-renew-flows`）+ `atPort`/`odd` 保护带、`CapElsewhere` 29 站 Akamai SNI 轮换与逗号分隔自定义 `look-name`、三桶 `trialGate` 抗泛洪隔离、64 槽分块 `RecvStore`、`PR #83/#89` 空闲流免扫描与有界 1-RTT `lull` 卡顿探活、`PR #76–#81` Along FEC/PMTU 修复、1-RTT 后量子 **`CapPQ`（FIPS 203 ML-KEM-768 + X25519 `InPieces`）**、持续滑动窗口 **`CapAlong` 流式 UDP FEC**、紧凑 **`Cap312`** 多路径流条带化 + `brief` 交互专用条带、24 小时 **`CapWaits` + `KeepOver`** 会话保活、**`CapBack`** 0-RTT 瞬间恢复、BBR `back`/`unheard` 上下行解耦、主动 PMTU 探测（`CapProbed`）及 Linux `recvmmsg`/`sendmmsg` + UDP GSO 批量收发。
- **`:15300` 单端口多伪装并发自动识别（默认 `--look auto`）**：
  - **UDP（`15000-15999 -> :15300`）**：单端口同时兼容 Chrome 159 `look=quic`、传统 `-obfs`（`quic`/`dtls`/`tls`/`none`）与明文 Wire v2 客户端，并动态镜像 SNI。
  - **TCP（`:15300`，保留三栈移动回落）**：单一裸 TCP 监听套接字先通过 `StreamTLS` + `AcceptTLS` 探测首条 TLS 记录，同时无感路由 **Chrome 159 `look=tls`**（免证书 REALITY 风格拟态）、**标准 `TCP/TLS`**（`CapPQ` / `obfs=tls` / CA 认证或自签 TLS）以及**非客户端 HTTPS 主动探测**（有界 HTTP 伪装反代） —— 保障沙盒 iOS（`NEPacketTunnelProvider`）与非 Root Android（`VpnService`）在 UDP 被封锁环境下依然畅通。
- **非 Cloudflare 默认伪装 SNI（`www.fastly.com`）**：默认使用 **`www.fastly.com`**（`--sni www.fastly.com` / `--look-site www.fastly.com:443`，自签证书默认 CN `www.fastly.com`） —— 已实测支持 HTTP/2 + HTTP/3（`alt-svc: h3=":443"`）、TLS 1.3 与 QUIC `X25519MLKEM768`（`0x11ec`）、国内 DNS 解析干净且零 Cloudflare 依赖。
- **可选内核态 Fake-TCP（`--faketcp-port`）**：通过 `RunTripleTunServerWith` 在同一张 `tsub0` 上同时运行 UDP + TCP/TLS + 内核态 Fake-TCP（`TCP_REPAIR` 接管）。
- **原生私有 Mesh（`--mesh`、`--mesh-new`、`--mesh-join`、`--out`）**：让 Linux VPS 直接加入与 Yamabiko `Machines` 界面一致的去中心化 `*.internal` Mesh 网络（Ed25519 证书、CRDT 状态同步、只读 DHT 发现、严格单跳盲中继、带 60 秒 `tryAfar` 回滚的远端运维）。
- **`nftables` 泛洪防护与双栈端口跳跃（默认 `--firewall` 开启）**：启用 `tsubasa-tun` 内置 `-firewall`（泛洪防护、OpenNAT、Flowtable 加速），配合持久化 `inet tsubasa_hop`（`nat prerouting priority -92` + `filter prerouting -150` `stranger` 陌生源限速）。
- **0.2 秒热重载与本地 Unix Socket 控制面**：systemd 配置 `ExecReload=/bin/kill -HUP $MAINPID`，开启 `-control unix:/run/tsubasa/control.sock`（`--status` 展示 `/v1/users` 与 `/v1/flows`），并针对 `<= 600 MiB` 低内存 VPS 自动启用 `-conn-window 16M`、`GOMEMLIMIT=140MiB`、`GOGC=50`、受限 `128 MiB` LZ4 `zram` 与低优先级 `1 GiB` `/swapfile`。

---

## 一、准备工作

1. **一台 Linux VPS**
   - 推荐系统：Debian 12/13、Ubuntu 22.04/24.04、Rocky / AlmaLinux 9（`amd64` 或 `arm64`，支持 `systemd` 与 `/dev/net/tun`）。
   - 硬件配置：1 vCPU 与 512 MiB–1 GiB 内存即可稳定运行。
   - 云厂商安全组 / 外部防火墙需放行：
     - **UDP `15000-15999`**（端口跳跃区间；传 `--no-hop` 时只需放行主 UDP 端口 `15300`）
     - **TCP `15300`**（`look=tls` + `TCP/TLS` + HTTPS 伪装并发自动识别端口，默认与 UDP 同端口）
     - **TCP `15301`**（可选 —— 仅在使用 `--faketcp-port 15301` 或 ≤64 端口连续段开启 Fake-TCP 时需要，须与 `--port`/`--tcp-port` 不重叠）
     - **TCP `80`**（仅在使用 `--domain` 通过 Certbot 首次申请 Let's Encrypt 证书时临时需要）
2. **选择伪装 / 证书模式**
   - **自动识别三栈模式（`--look auto`，默认且推荐）**：在 `:15300` 上同时兼容 `look=quic`、`look=tls`、`obfs=tls`、UDP 明文、标准 `TCP/TLS` 与 HTTPS 伪装，默认伪装 SNI 为 **`www.fastly.com`**（可用 `--sni <域名>` 或 `--look-site <域名:端口>` 覆盖）。未传 `--domain`/`--cert` 时自动生成自签 ECDSA P-256 证书（CN `www.fastly.com`）。
   - **纯免证书 Chrome 159 拟态（`--look quic --sni www.fastly.com`）**：**无需域名与本地证书**（跳过证书生成与 `-tcp-cert`/`-tcp-key`/`-tcp-masquerade`）。UDP（`look=quic`）与 TCP（`look=tls`）均在 Chrome 159 ClientHello 中完成密码学认证，非认证探测流量直接转发至 `--look-site`（`www.fastly.com:443`）。
   - **自有域名 CA 证书模式（`--domain <YOUR_DOMAIN>` 或 `--cert`/`--key`）**：采用真实 Let's Encrypt 或自有 CA 证书，同时在 `:15300` 保留 `look=tls` + 严格 CA 校验 `TCP/TLS` + 有界 HTTPS 伪装，续签证书自动热重载。

---

## 二、一键脚本部署（单脚本三模合一，推荐）

在 VPS 上使用单一脚本 [scripts/install-node.sh](../scripts/install-node.sh)（安装后自动注册 `yamabiko-node` 快捷命令）：

```bash
# 1. 一键全功能默认部署（管道/非交互零提示：UDP + 跳跃 + TCP/TLS 自动识别 + 自动 Fake-TCP + www.fastly.com + 防火墙）
curl -fsSL https://raw.githubusercontent.com/theslugger/yamabiko-slugger/main/scripts/install-node.sh | sudo bash

# 2. 交互式中文管理菜单（部署、秒级开关 Fake-TCP、切 SNI、Mesh、查链接、热升级、卸载）
curl -fsSL https://raw.githubusercontent.com/theslugger/yamabiko-slugger/main/scripts/install-node.sh -o yamabiko-node.sh && chmod +x yamabiko-node.sh && sudo ./yamabiko-node.sh

# 3. Agent / 自动化一键模式（--yes 零交互 + --json 纯净 JSON 输出 + --apply 2 秒改配免重编 Go）
sudo yamabiko-node --yes --json
sudo yamabiko-node --apply --faketcp-port 443 --sni www.fastly.com --json
```

### 常用部署组合

```bash
# 1. 免证书 Chrome 159 QUIC/TLS 1.3 拟态（默认 SNI：www.fastly.com）
sudo ./yamabiko-node-install.sh --look quic --sni www.fastly.com --name 东京节点

# 2. 三栈同服 + 原生 Mesh 组网（UDP + TCP 自动识别 + Fake-TCP + Mesh + 泛洪防护）
sudo ./yamabiko-node-install.sh \
  --look auto \
  --sni www.fastly.com \
  --faketcp-port 15301 \
  --mesh /etc/tsubasa/mesh \
  --mesh-new \
  --name 东京Mesh节点

# 3. 加入已有 Mesh 网络（推荐通过环境变量传入口令，避免出现在 ps 进程列表）
TSUBASA_MESH_JOIN='tsubasa-join:...' sudo -E ./yamabiko-node-install.sh \
  --mesh /etc/tsubasa/mesh \
  --name 边缘节点

# 4. 自有域名 Let's Encrypt 证书（严格外层 SNI 校验 + 有界 HTTPS 伪装）
sudo ./yamabiko-node-install.sh --domain vpn.example.com --name 香港节点

# 5. 复用已有证书与自定义端口 / 跳跃段 / Fake-TCP
sudo ./yamabiko-node-install.sh \
  --cert /path/to/fullchain.pem \
  --key /path/to/privkey.pem \
  --port 25300 \
  --hop 25000-25999 \
  --faketcp-port 25301 \
  --masquerade https://example.org/ \
  --name 自定义节点

# 6. 关闭端口跳跃（单一 UDP/TCP 端口）
sudo ./yamabiko-node-install.sh --no-hop --port 15300
```

### 完整参数速查表

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--host <域名\|IP\|auto>` | `auto` | 写入 `tsubasa://` 分享链接的连接域名或 IP（配置 `--domain` 时默认使用该域名；传 `auto` 恢复公网 IP）。 |
| `--sni <域名>` | `www.fastly.com` | 伪装 SNI 域名（同步作为 `--look-site <域名>:443` 快捷方式及自签证书默认 CN）。实测验证的非 Cloudflare Fastly 站点，支持 TLS 1.3 + HTTP/3 `X25519MLKEM768`。 |
| `--look <auto\|quic\|none>` | `auto` | `auto` 在 `:15300` 同时启用 `look=tls` + 标准 `TCP/TLS` + HTTPS 伪装及 UDP 自动识别；`quic` 跳过本地证书并将探测转发至 `--look-site`。 |
| `--look-site <host:port>` | `www.fastly.com:443` | 显式指定主动探测伪装目标站点（严格 `域名:端口` 白名单，拒绝纯 IP 字面量与特殊字符）。 |
| `--port <端口>` / `--tcp-port <端口>` | `15300` | 主 UDP 与 TCP 监听端口（`--tcp-port` 默认与 `--port` 相同）。 |
| `--faketcp-port <端口\|段\|none>` | 关闭 | 可选内核 Fake-TCP 端口或 ≤64 端口连续范围（不可与 `--port`/`--tcp-port` 重叠）；`--upgrade` 时传 `none` 关闭。 |
| `--hop <起始-结束>` / `--no-hop` | `15000-15999` | 双栈 `nftables` UDP 端口跳跃范围（`inet tsubasa_hop` priority `-92` + `stranger` 陌生源限速）。 |
| `--firewall` / `--no-firewall` | 开启 | 开关 `tsubasa-tun` 内置 `nftables` 泛洪防护、OpenNAT 与 Flowtable 加速规则。 |
| `--mesh <目录\|none>` | 关闭 | 原生 Mesh 密钥/状态目录（如 `/etc/tsubasa/mesh`），配合 `--mesh-new`（仅打印一次 `tsubasa-owner:` 根密钥）或 `TSUBASA_MESH_JOIN=...`（`--mesh-join`）。 |
| `--out <目标\|none>` | 关闭 | 可选 Mesh 外网出口节点（格式 `NAME` 或 `BY>NAME`，传 `none` 恢复直出）。 |
| `--domain <域名>` / `--cert` + `--key` | 自签证书 | 自动签发 Let's Encrypt 证书或复用已有 PEM 证书与私钥。 |
| `--masquerade <URL>` | `https://news.ycombinator.com/` | `--look auto`/`none` 下非 tsubasa HTTPS 主动探测的有界反代目标（传空串 `""` 禁用）。 |
| `--psk <密钥>` / `TSUBASA_PSK` | 32 位随机密钥 | 自定义连接密钥（建议用 `TSUBASA_PSK` 环境变量传入避免在 `ps` 暴露）；`--reset-psk` 重装轮换密钥。 |
| `--name <备注>` / `--tun-addr <CIDR>` | 自动 / `10.9.0.1/24` | 分享链接 `#名称` 与服务端 TUN 子网。 |
| `--binary <路径>` | 源码编译 | 直接安装预编译 `tsubasa-tun`（跳过 VPS 编译，支持原地传入 `/usr/local/bin/tsubasa-tun`）。 |

> **内建安全加固特性**：
> - 严格校验所有 CLI 参数（拒绝空白、换行、shell 元字符与 `..` 路径穿越）。
> - 锁定上游 `AFK-in-RL/tsubasa` `v314.03` 提交 SHA（`9d26211`），校验官方 Go 工具链 SHA-256（`GOTOOLCHAIN=local`）。
> - `mktemp -d`（`0700`）临时目录配合 `EXIT` 清理；写入密钥与 `/etc/tsubasa/tun.env`（`0600`）前通过 `umask 077` 与 `0700` 目录权限杜绝权限竞态。
> - 若本机启用 **UFW**，自动放行入站端口并配置 `ufw route allow in on tsub0 out on <WAN_IF>`，避免默认 `DROP` 转发策略导致“连上却无外网”。
> - 自动安装 `/usr/local/share/doc/tsubasa/{LICENSE,NOTICE}`。

### 常用运维命令

```bash
sudo ./yamabiko-node-install.sh --status      # 查看服务健康、/v1/users 与 /v1/flows、nft 防护/跳跃计数、Mesh 节点与日志
sudo ./yamabiko-node-install.sh --show-link   # 重新打印 tsubasa:// 分享链接
sudo yamabiko-node --upgrade                 # 无损升级（>=313.05 且参数未变时自动走 0.2s systemctl reload 热升级）
sudo ./yamabiko-node-install.sh --upgrade --allow-protocol-upgrade  # 确认 Wire v1 -> Wire v2 跨代升级
sudo ./yamabiko-node-install.sh --uninstall   # 完整卸载服务、nft/UFW 规则、配置文件与脚本创建的 zram/swap
```

---

## 三、手动编译 / 交叉编译（高级用户）

本仓库 `third_party/tsubasa/` 内置完整的 `314.03-yamabiko` 服务端源码（需要 **Go `1.27.5+`**；一键脚本在缺少 Go 时会自动安装 `go1.27.5`）。

### 3.1 本地交叉编译并交由脚本托管部署

```bash
git clone https://github.com/theslugger/yamabiko-slugger.git
cd yamabiko-slugger/third_party/tsubasa

go version   # 需 Go 1.27.5+
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOTOOLCHAIN=local \
  go build -trimpath -ldflags "-s -w" -o tsubasa-tun ./cmd/tsubasa-tun
```

将 `tsubasa-tun` 上传到 VPS 后，使用 `--binary` 跳过编译并自动完成内核参数、证书、systemd、防火墙与 Mesh 配置：

```bash
sudo ./yamabiko-node-install.sh --binary ./tsubasa-tun --sni www.fastly.com --name 自建节点
```

### 3.2 纯手动配置参考

1. 安装 `tsubasa-tun` 至 `/usr/local/bin/tsubasa-tun`（`0755`），并复制 `third_party/tsubasa/{LICENSE,NOTICE}` 至 `/usr/local/share/doc/tsubasa/`。
2. 在 `/etc/sysctl.d/99-tsubasa.conf` 开启 `net.ipv4.ip_forward = 1`、`fq`、`bbr` 及 64 MiB 套接字缓冲。
3. 以 `0700`/`0600` 权限创建 `/etc/tsubasa/tun.env` 并写入 `TSUBASA_PASSWORD=<32位随机密钥>`。
4. 启动参数参考 —— **并发自动识别 + 三栈 Fake-TCP + Mesh**：
   ```text
   /usr/local/bin/tsubasa-tun \
     -mode server \
     -listen :15300 \
     -tcp-listen :15300 \
     -tcp-cert /etc/tsubasa/tls/server.crt \
     -tcp-key /etc/tsubasa/tls/server.key \
     -tcp-masquerade https://news.ycombinator.com/ \
     -faketcp-listen :15301 \
     -look-site www.fastly.com:443 \
     -tun-addr 10.9.0.1/24 \
     -gateway -multi -streams -fec -firewall \
     -mesh /etc/tsubasa/mesh \
     -control unix:/run/tsubasa/control.sock
   ```
   或 **纯免证书 `-look quic` 模式**（省略 `-tcp-cert` / `-tcp-key` / `-tcp-masquerade` 并增加 `-look quic`）：
   ```text
   /usr/local/bin/tsubasa-tun \
     -mode server \
     -listen :15300 \
     -tcp-listen :15300 \
     -look quic \
     -look-site www.fastly.com:443 \
     -tun-addr 10.9.0.1/24 \
     -gateway -multi -streams -fec -firewall \
     -control unix:/run/tsubasa/control.sock
   ```
   - 配置 `-tcp-cert` 时，`StreamServer`（`StreamTLS != nil`）会在裸 TCP `:15300` 上优先通过 `AcceptTLS` 识别 Chrome 159 `look=tls`，其余标准 TLS 握手自动重放首包并经 `tls.Server` 进入标准 `TCP/TLS` + 有界 HTTPS 伪装路径。
   - 在 systemd 单元中配置 `ExecReload=/bin/kill -HUP $MAINPID` 即可支持 0.2 秒热升级。
   - 若启用 UFW 且默认转发为 `DROP`，请执行 `ufw route allow in on tsub0 out on <WAN_IF>`。
5. 加载 `/etc/tsubasa/porthop.nft`（priority `-92`，位于 OpenNAT `-95` 与 `nobodys` `-90` 之间，并附带 `stranger` 限速）。

---

## 四、部署验收与控制面监控

```bash
# 1. 验证服务端版本（应输出 313.90-yamabiko 与 wire protocol 2）
/usr/local/bin/tsubasa-tun -version

# 2. 查看综合状态（服务、/v1/users、/v1/flows、nft 防护与跳跃计数、Mesh 节点、日志）
sudo ./yamabiko-node-install.sh --status

# 3. 核对虚拟网卡、端口监听、NAT 表与端口跳跃表
ip addr show dev tsub0
ss -ulnp | grep tsubasa-tun
ss -tlnp | grep tsubasa-tun
nft list table ip tsubasa_gw_10_9_0_0_24
nft list table inet tsubasa_hop

# 4. 直接查询本地 Unix Socket 控制面 API
curl --unix-socket /run/tsubasa/control.sock http://localhost/v1/users
curl --unix-socket /run/tsubasa/control.sock http://localhost/v1/flows

# 5. 确认上游许可与声明文件已安装
ls -l /usr/local/share/doc/tsubasa/
```

---

## 五、`tsubasa://` 分享链接与参数说明

全平台原生客户端（iOS / macOS / Android / Windows）通用同一 `tsubasa://` 链接格式（兼容上游 `-link` 参数）：

```text
# 1. 推荐（v3.4.0）：Chrome 159 QUIC/TLS 1.3 拟态（默认非 Cloudflare SNI）
tsubasa://<PSK>@<VPS_IP>:15300?look=quic&sni=www.fastly.com&hop=15000-15999#节点名称

# 2. 三栈主链接（Chrome 159 拟态 + 桌面端 Fake-TCP 端口提示）
tsubasa://<PSK>@<VPS_IP>:15300?look=quic&sni=www.fastly.com&hop=15000-15999&faketcp=15301#节点名称

# 3. Fake-TCP 专用直连链接（macOS Root TUN / Windows 管理员服务 + 自备 WinDivert）
tsubasa://<PSK>@<VPS_IP>:15301?transport=faketcp&look=quic&sni=www.fastly.com#节点名称-FakeTCP

# 4. 传统 CA 证书模式（已配置 --domain / 有效 CA 证书，强制校验 SNI）
tsubasa://<PSK>@<VPS_IP>:15300?obfs=quic&hop=15000-15999&sni=<YOUR_DOMAIN>#节点名称

# 5. 默认自签证书模式（sni 留空，UDP + 免 CA 校验 TCP/TLS 回落）
tsubasa://<PSK>@<VPS_IP>:15300?obfs=quic&hop=15000-15999#节点名称

# 6. 多地址服务端（also=）+ 关闭端口跳跃
tsubasa://<PSK>@<VPS_IP_1>:15300?look=quic&sni=www.fastly.com&also=<VPS_IP_2>:15300&hop=off#节点名称
```

### 参数对照表（导出与导入范围）

| 部分 / 参数 | 说明 | 分享链接导出 | 导入解析支持 |
|---|---|---|---|
| `<PSK>` (`user`) | 连接密钥（经 Argon2id 派生为 32 字节 PSK） | 是 | 是 |
| `<HOST>:<PORT>` | 服务器公网 IP/域名与主端口（IPv6 使用 `[addr]:port`） | 是 | 是 |
| `also` | 逗号分隔的额外服务器地址，用于多路径条带化（`CarryFew`） | 是（非空时） | 是 |
| `look` | Chrome 159 浏览器拟态：`quic` 或 `tls`（需配合 `sni=` 伪装域名） | 是（启用拟态时） | 是 |
| `obfs` | 传统外层混淆：`quic` / `dtls` / `tls` / `none`（`off`）（设置 `look=` 时忽略） | 是（非拟态且启用时） | 是 |
| `hop` | UDP 端口跳跃区间（如 `15000-15999`）；`off` 或 `none` 关闭跳跃 | 是（非空时） | 是 |
| `sni`（兼容 `look_name`） | `look=` 模式下对应服务端 `--sni` / `--look-site`；传统模式下为外层 TLS SNI，非空时强制校验 CA 证书链与主机名（`insecure` 不会绕过） | 是（非空时） | 是 |
| `transport` | `auto`（默认：UDP 优先 + 自动回落 TCP/TLS）、`udp`、`tcp`、`faketcp`、`faketcp-auto` | 仅非 `auto` 时 | 是 |
| `faketcp` | 三栈服务端的 Fake-TCP 端口（如 `15301`） | 是（非空时） | 是 |
| `pq` | 后量子 ML-KEM-768（`CapPQ`）：默认开启（`1`），非拟态链路可设 `pq=0` 关闭 | 仅 `0` 时 | 是 |
| `tun` / `ip` | 可选固定客户端 TUN CIDR（导入上游 `-multi -link` 的 `.0/24` 网段时自动挑选有效主机 IP） | 否（本地配置；Android 非空时导出） | 是 |
| `paths` | 多路径并发 UDP 数量（`1`–`8`，默认 `4`） | 否（本地配置；Android 非 4 时导出） | 是 |
| `#<NAME>` (`fragment`) | 节点名称（Android 深度链接导入前会弹出确认对话框核对主机、端口与 SNI） | 是 | 是 |

> **Fake-TCP 客户端限制说明**：Fake-TCP 支持 **macOS Root TUN 守护进程**（`SOCK_RAW` + `/dev/bpf*` + 引用计数 `pf` 锚点）与 **Windows 管理员服务**（需用户自行获取官方 WHQL 签名 **WinDivert 2.2+** `WinDivert.dll` + `WinDivert64.sys` 放入 `yamabiko-daemon.exe` 同目录 —— 因 LGPLv3/GPLv2 许可绝不内置，且*可能与内核级游戏反作弊软件冲突*）。沙盒 **iOS** 与非 Root **Android** 会自动回落至 UDP（`look=quic`）/ TCP（`look=tls` 或 `TCP/TLS`）。

---

## 六、常见问题排查

1. **客户端提示协议不匹配或握手失败？**
   - 检查 `/usr/local/bin/tsubasa-tun -version` 是否包含 `wire protocol 2`（`313.90-yamabiko`）。
   - 核对客户端连接密钥与 `/etc/tsubasa/tun.env` 中的 `TSUBASA_PASSWORD` 是否一致。
2. **已连接，但无法访问外网？**
   - 检查 `sysctl net.ipv4.ip_forward` 是否为 `1`。
   - 若启用了 UFW，执行 `ufw status verbose` 确认存在 `in on tsub0 out on <WAN_IF>` 转发放行规则（缺失时执行 `ufw route allow in on tsub0 out on <WAN_IF>`）。
   - 执行 `nft list tables` 确认存在对应子网的 `tsubasa_gw_*` NAT 表。
3. **一直“连接中”且服务端无任何握手日志？**
   - 检查云安全组是否放行 **UDP `15000-15999`**（或自定义跳跃区间）及 **TCP `15300`**。
   - 核对 `nft list table inet tsubasa_hop` 的 `iifname` 与 `ip -4 route show default` 主出口网卡是否一致（不一致时使用 `--wan-if <网卡名>` 重新部署）。
   - 实时查看日志：`journalctl -u tsubasa-tun -f`。
4. **TCP `:15300` 同端口 `look=tls` 与标准 `TCP/TLS` 回落排查**
   - `313.90-yamabiko` 默认 `--look auto` 已在单个 `:15300` 端口上同时兼容 Chrome 159 `look=tls` 与标准 `TCP/TLS`（并将主动 HTTPS 探测转至 `-tcp-masquerade`）。若使用纯 `--look quic` 模式，请确认 VPS 可正常访问所配置的 `--sni` / `--look-site`。
5. **查看当前传输通道与后量子状态**
   - **`UDP+BBR`**：已协商 Wire v2 `-streams` 与 `CapAlong` 流式 UDP FEC（支持 Chrome 159 `look=quic`、`obfs` 或明文）。
   - **`TCP/TLS`**：UDP 受阻或严重劣化时已自动回落至 `:15300`（Chrome 159 `look=tls` 或标准 `TCP/TLS`）。
   - **`Fake-TCP`**：仅在 macOS Root TUN 或 Windows 管理员服务（自备 WinDivert 2.2+）上激活。
   - **`PQ` 徽章**：表示已完成 1-RTT FIPS 203 ML-KEM-768（`CapPQ`）后量子混合密钥交换。
