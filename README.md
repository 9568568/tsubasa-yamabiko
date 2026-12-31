<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner.svg" />
  <img alt="Yamabiko — Native Multi-Platform Client &amp; Decentralized Mesh Stack for tsubasa v314.03" src="docs/assets/banner.svg" width="100%" />
</picture>

<br />

**Native multi-platform clients (macOS · iOS · Android · Windows), decentralized `*.internal` Mesh, and hardened Linux deployment for [`tsubasa`](https://github.com/AFK-in-RL/tsubasa) Wire Protocol v2 (`314.03-yamabiko`).**

*Swift + C NEON/PMULL SIMD · Kotlin + C99 NEON FEC · Rust + GPUI — Zero Go runtime on clients · Zero Electron/WebView · Zero bundled nodes*

<p>
  <a href="https://github.com/theslugger/yamabiko-slugger/releases/latest"><img src="https://img.shields.io/github/v/release/theslugger/yamabiko-slugger?style=flat-square&color=008803&label=Release" alt="Latest Release" /></a>
  <a href="https://github.com/theslugger/yamabiko-slugger/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/theslugger/yamabiko-slugger/ci.yml?branch=main&style=flat-square&label=CI" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/Platforms-macOS%20%C2%B7%20iOS%20%C2%B7%20Android%20%C2%B7%20Windows%20%C2%B7%20Linux-0071E3?style=flat-square" alt="Platforms" />
  <img src="https://img.shields.io/badge/Protocol-tsubasa%20v314.03-00866B?style=flat-square" alt="Protocol tsubasa v314.03" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-6A3D9A?style=flat-square" alt="PolyForm Noncommercial 1.0.0" /></a>
</p>

<p>
  <a href="README.md"><img src="https://img.shields.io/badge/Language-English-0F172A?style=flat-square" alt="English" /></a>
  <a href="README.zh-CN.md"><img src="https://img.shields.io/badge/%E8%AF%AD%E8%A8%80-%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-334155?style=flat-square" alt="简体中文" /></a>
</p>

[Highlights](#highlights) · [Architecture](#architecture) · [One-Click Server](#one-click-server-deploy) · [Clients & Mesh](#4-platform-clients--mesh-quick-start) · [vs. Upstream](#comparison-vs-upstream) · [Build from Source](#build-from-source) · [License](#upstream-attribution--license)

</div>

---

> [!IMPORTANT]
> **Independent, Unofficial Native Client** — `theslugger/yamabiko-slugger` implements the [`AFK-in-RL/tsubasa`](https://github.com/AFK-in-RL/tsubasa) **Wire Protocol v2 (`min=2, max=2`)** and is inspired by [`AFK-in-RL/yamabiko`](https://github.com/AFK-in-RL/yamabiko). It is **not affiliated with, maintained by, or endorsed by `AFK-in-RL`**, and is governed by the **PolyForm Noncommercial License 1.0.0** (source-available, noncommercial).

---

## Highlights

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>⚡ 3-Language Native Core (Zero Go / Zero Electron)</strong><br />
      Clean-room native protocol &amp; Mesh engines in <strong>Swift + C ARMv8 <code>PMULL+EOR3</code> SIMD</strong> (Apple), <strong>Kotlin + C99 NEON FEC</strong> (Android), and <strong>Rust + GPUI</strong> (Windows) — verified against live Go <code>v314.03</code> interop tests.
    </td>
    <td width="50%" valign="top">
      <strong>📱 &lt;15 MiB iOS Memory Engineering</strong><br />
      Tuned specifically for Apple's strict 50 MiB <code>NEPacketTunnelProvider</code> Jetsam ceiling (<code>recvCap &le; 14 MiB</code>, bounded stream &amp; Mesh windows, 60 s idle talk reaper, 0 Hz idle quiescence) while sustaining 200+ Mbps on lossy high-RTT links.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>🔐 <code>v314.03</code> 1-RTT PQ + <code>CapAlong</code> FEC + <code>CapCredit</code></strong><br />
      FIPS 203 <strong>ML-KEM-768 + X25519</strong> 1-RTT <code>InPieces</code> handshake, continuous sliding-window streaming UDP FEC (<code>CapAlong</code>), compact <code>Cap312</code> multi-path striping, in-session QUIC flow renewal (<code>CapCredit</code>), 24-hour idle retention (<code>CapWaits</code> / <code>KeepOver</code>), and <code>CapBack</code> 0-RTT resume.
    </td>
    <td width="50%" valign="top">
      <strong>🎭 Multi-Disguise Auto-Detect + Triple-Stack Fallback</strong><br />
      Simultaneously auto-detects Chrome 159 <code>look=quic</code>, <code>look=tls</code>, <code>obfs=tls</code>, plain UDP, and standard <strong>TCP/TLS + HTTPS masquerade</strong> on a single <code>:15300</code> port — plus optional kernel Fake-TCP — keeping sandboxed iOS &amp; Android connected even when UDP is blocked.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>🕸️ Decentralized Native Mesh (<code>*.internal</code> &amp; <code>Machines</code>)</strong><br />
      Bit-exact Go <code>v314.03</code> Mesh CRDT, Ed25519 certs, pairwise X25519 keys, read-only BitTorrent DHT discovery, strict 1-hop blind relay, scoped <code>*.internal</code> DNS, QR invite/share, <code>NAME.internal</code> / <code>BY&gt;NAME.internal</code> exits, and remote Linux node inspector with 60 s <code>tryAfar</code> rollback.
    </td>
    <td width="50%" valign="top">
      <strong>🛡️ 0.2 s Zero-Downtime Reload &amp; Flood Shield</strong><br />
      <code>systemctl reload</code> (<code>anew</code> + <code>Hold()</code>/<code>GoOn()</code>) upgrades server binaries live in ~0.2 s without dropping sessions, paired with <code>nftables</code> <code>-firewall</code> flood protection, <code>inet tsubasa_hop</code> (priority <code>-92</code>), and <code>stranger</code> rate-limiting.
    </td>
  </tr>
</table>

---

## Architecture

```mermaid
flowchart LR
    subgraph Clients["Native Clients (Zero Go / Zero Electron)"]
        MAC["macOS 14+ · SwiftUI · utun · Root Fake-TCP"]
        IOS["iOS 17+ · SwiftUI · NEPacketTunnel (sub-15 MiB)"]
        AND["Android 8+ · Compose M3 · Pure Kotlin VpnService"]
        WIN["Windows 10/11 · Rust GPUI · WinTun / WinDivert*"]
    end

    subgraph Transports["Auto-Detected Transports (Single Server)"]
        T1["UDP :15000-15999 to :15300 · look=quic / obfs / plain · 1-RTT PQ + CapAlong FEC"]
        T2["TCP :15300 Auto-Detect · Chrome 159 look=tls + TCP/TLS + HTTPS Masquerade"]
        T3["TCP :15301 Optional Fake-TCP · Kernel TCP_REPAIR (macOS Root / WinDivert*)"]
        T4["Mesh UDP Door · Direct NAT Traversal / 1-Hop Blind Relay · Read-Only DHT"]
    end

    subgraph Server["Linux VPS and Private Mesh"]
        SRV["tsubasa-tun 314.03-yamabiko · 0.2s Live Reload · nftables Flood Shield"]
        MESH["*.internal Mesh · Scoped DNS · Machines UI · Direct and Relay Exits"]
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

*\*Windows Fake-TCP optionally loads user-supplied official WHQL-signed WinDivert 2.2+ (never bundled).*

---

## One-Click Server Deploy (Unified Script: Full-Feature · Interactive · Agent CLI)

One consolidated script ([`scripts/install-node.sh`](scripts/install-node.sh)) deploys **`314.03-yamabiko`** on any Linux VPS (Debian 12/13, Ubuntu 22.04/24.04, Rocky/Alma 9, `amd64` or `arm64`) and registers the `yamabiko-node` shortcut:

```bash
# 1. One-click full-featured deploy (UDP :15300 + port-hop + TCP/TLS auto-detect + Fake-TCP auto :443/15301 + Fastly SNI + firewall)
curl -fsSL https://raw.githubusercontent.com/theslugger/yamabiko-slugger/main/scripts/install-node.sh | sudo bash

# 2. Interactive Chinese management menu (install / toggle Fake-TCP / switch SNI / Mesh / links / live reload / uninstall)
curl -fsSL https://raw.githubusercontent.com/theslugger/yamabiko-slugger/main/scripts/install-node.sh -o yamabiko-node.sh && chmod +x yamabiko-node.sh && sudo ./yamabiko-node.sh

# 3. AI Agent / automation headless CLI (zero prompts + pure JSON stdout + 2s --apply config reload without Go rebuild)
sudo yamabiko-node --yes --json
sudo yamabiko-node --apply --faketcp-port 443 --sni www.fastly.com --json
```

> [!TIP]
> **Full-Featured Out of the Box + QUIC-First Defaults + Official Upstream `v314.03` Interop**
> By default, a single `tsubasa-tun` process enables **UDP `15000-15999 → :15300`**, **TCP `:15300`** simultaneous auto-detection (**Chrome 159 `look=quic`**, **`look=tls`**, **`obfs=tls`**, **plain UDP**, and **standard `TCP/TLS` + HTTPS masquerade**), **Fake-TCP** (auto-selecting `:443` when free, else `:15301`, with non-Cloudflare **`www.fastly.com:443`** cover splice), and **`-firewall`** (flood shield + OpenNAT + CVE-2021-3773 isolation), exporting **`look=quic&hello=browser`** links by default (with `--host <domain|ip>` support for domain+port links). All four Yamabiko clients also natively import official upstream `AFK-in-RL/tsubasa` `v314.03` links (including `ports=` multi-port UDP failover, domain+port endpoints, SNI-less `look=quic`/`look=tls` auto-29-site rotation, comma-separated custom `look-name`, `-peers` lines, dual-stack `ip=`, and Base64/multi-line subscriptions).

### Quick Flags Reference

| Flag | Default / Example | Description |
|---|---|---|
| `-y, --yes` | auto on pipe | Headless one-click full-featured install (zero interactive prompts). |
| `--menu` | auto on TTY (no args) | Launches the interactive management menu (also available anytime via `sudo yamabiko-node`). |
| `--apply` | — | Fast (~2 s) config-only update on an existing node without recompiling Go (toggle Fake-TCP, SNI, look, ports, Mesh). |
| `--json` | off | Emits pure structured JSON on `stdout` (`--yes`, `--apply`, `--upgrade`, `--show-link`, `--status`) for AI Agents & automation. |
| `--faketcp-port <auto\|port\|range\|none>` | `auto` (`443` else `15301`) | Kernel Fake-TCP port or ≤64-port range alongside UDP & TCP/TLS (`--no-faketcp` or `none` disables). |
| `--host <domain\|ip\|auto>` | `auto` (public IP / `--domain`) | Hostname or IP written into exported `tsubasa://` share links (supports `domain:port` resolution across all 4 clients). |
| `--sni <domain>` | `www.fastly.com` | Cover SNI domain (self-signed CN & `--look-site <domain>:443` shorthand; non-Cloudflare Fastly default). |
| `--look <mode>` | `auto` (`auto` \| `quic` \| `none`) | `auto` serves `look=quic`, `look=tls`, `obfs=tls`, standard `TCP/TLS`, and HTTPS masquerade on `:15300` (exports `look=quic&hello=browser` by default); `quic` skips local certs. |
| `--mesh <dir>` | off (e.g. `/etc/tsubasa/mesh`) | Enables native Mesh on the VPS (`--mesh-new`, `TSUBASA_MESH_JOIN=...`, optional `--out NAME`). |
| `--upgrade` / `--status` / `--show-link` / `--uninstall` | — | 0.2 s `systemctl reload` upgrade, live `/v1/users` & `/v1/flows` status, 3-format links (universal QUIC / Fake-TCP / official upstream `v314.03`), or full cleanup. |

> Open cloud firewall ports: **UDP `15000-15999`**, **TCP `15300`**, **TCP `443`** (or your chosen Fake-TCP port), and **TCP `80`** (only during Let's Encrypt `--domain` issuance). Full server guide: **[docs/server-setup.md](docs/server-setup.md)** ([中文部署指南](docs/server-setup-guide.md)).

---

## 4-Platform Clients & Mesh Quick Start

Download prebuilt releases from **[GitHub Releases (`releases/latest`)](https://github.com/theslugger/yamabiko-slugger/releases/latest)** and import the `tsubasa://` share URI printed by the installer.

### Client Platform Matrix

| Platform | Artifact | Requirements & Stack | Notes & Special Guidance |
|---|---|---|---|
| **macOS** | `Yamabiko-macOS-v3.5.8-arm64.dmg` | macOS `14.0+` (`arm64` / `x86_64`) · SwiftUI + `MenuBarExtra` + `YamabikoDaemon` + C NEON/PMULL | Drag `Yamabiko.app` into `/Applications`. For ad-hoc signed builds, clear Gatekeeper quarantine once: `xattr -cr /Applications/Yamabiko.app`. Supports Proxy, `utun` TUN, Root Fake-TCP (`SOCK_RAW` + BPF + ref-counted `pf` anchor), and `/etc/resolver/internal` Mesh. |
| **Windows** | `Yamabiko-Windows-v3.5.8-x64-Setup.exe`<br />`Yamabiko-Windows-v3.5.8-x64-Portable.zip` | Windows `10 / 11 / Server` (`x64`) · Rust + `gpui` + `yamabiko-daemon` + `YamabikoService` | Bundles official WHQL-signed `wintun.dll` 0.14.1 (SHA-256 verified) + NRPT `.internal` Mesh DNS. **Unbundled WinDivert note**: Optional Fake-TCP dynamically loads user-supplied official WHQL-signed **WinDivert 2.2+** (`WinDivert.dll` + `WinDivert64.sys` placed beside `yamabiko-daemon.exe`, never bundled due to LGPLv3/GPLv2). *Anti-cheat caution: disable Fake-TCP when playing games with kernel anti-cheat (Vanguard, BattlEye, EAC, ACE).* |
| **Android** | `Yamabiko-Android-v3.5.8.apk` | Android `8.0+` (`API 26–35`) · Kotlin/Compose M3 + `VpnService` + C99 NEON FEC (`libtsubasa_gf.so`) | Signed Release APK with zero Go runtime, 35 KB C99 NEON FEC accelerator, 4064 B high-speed TUN MTU, 0 Hz idle & Doze sleep, Quick Settings Tile, per-app split tunneling, and `addSearchDomain("internal")` Mesh. Non-root sandbox automatically uses Chrome 159 `look=quic` / `look=tls` + `TCP/TLS` fallback. |
| **iOS** | `Yamabiko-iOS-v3.5.8-unsigned.ipa` | iOS `17.0+` (`arm64`) · SwiftUI + `NEPacketTunnelProvider` + C NEON/PMULL (`<15 MiB`) | **TrollStore**: Install directly — ad-hoc entitlements include `packet-tunnel-provider` and `TROLLTROLL` IPC (`sendProviderMessage` telemetry/logs work out of the box). **Self-Sign (Feather / ESign / Sideloadly / Xcode)**: Sign both `Yamabiko.app` (`<your.id>`) and `PlugIns/PacketTunnel.appex` (`<your.id>.tunnel`) with a **paid Apple Developer certificate** with `Network Extensions (packet-tunnel-provider)` (bundle IDs derive dynamically; no hardcoded App Group needed). *Free 7-day Apple IDs cannot sign Network Extensions.* |

*\*Client UI strings are currently in Simplified Chinese (`zh_CN`); localization PRs are welcome (see [CONTRIBUTING.md](CONTRIBUTING.md)).*

### 3-Step `Machines` Mesh Quick Start

1. **Create** — Open the **`Machines`** tab on any client (or pass `--mesh /etc/tsubasa/mesh --mesh-new` on your Linux VPS) to initialize a decentralized Mesh network, and back up the one-time **`tsubasa-owner:`** root key offline.
2. **Join / Share via QR** — Tap **Invite** (`tsubasa-join:`, 24 h single-machine) or **Share** (`tsubasa-share:`, scoped guest access, 2-relay cap) to generate a QR code or link, and scan/import it on your other devices (iOS, macOS, Android, Windows, or Linux).
3. **Connect via `NAME.internal`** — Reach any device directly by `hostname.internal` (scoped DNS, no global DNS hijack), inspect/manage remote Linux nodes with 60 s `tryAfar` rollback, or route internet egress through any peer (`NAME.internal` or 1-hop `BY>NAME.internal`).

---

## Comparison vs. Upstream

We deeply respect the upstream authors of [`AFK-in-RL/tsubasa`](https://github.com/AFK-in-RL/tsubasa) and [`AFK-in-RL/yamabiko`](https://github.com/AFK-in-RL/yamabiko). All core wire protocol breakthroughs originate upstream; this independent fork focuses on native multi-platform client engineering, mobile reliability, and turnkey server operations:

| Dimension | Upstream (`AFK-in-RL/tsubasa` & `AFK-in-RL/yamabiko`) | Yamabiko Native Fork (`theslugger/yamabiko-slugger`) |
|---|---|---|
| **Protocol & Cryptography** | **Pioneered** `tsubasa` Wire v2 (`v313.90`), 1-RTT ML-KEM-768 PQ, `CapElsewhere` 29-site Akamai SNI rotation, `CapCredit` flow renewal, 64-entry chunked `RecvStore`, 1-RTT `lull` stall recovery, `CapAlong` streaming FEC, `CapWaits`, Chrome 159 mimicry, kernel Fake-TCP, Mesh CRDT/DHT, and 0.2 s `anew` reload. | Tracks upstream `v313.90` (`fbb9523`) bit-for-bit across all 4 native clients + conflict-free shared `SendBuffer` + unified `domain/suffix/keyword/cidr/port` (`direct/proxy/block`) rules + local-network DNS (`.lan`/`.home`/`.corp`/`.home.arpa`) + iOS LAN Mesh & ICMP ping + full official `tsubasa://` & subscription import compatibility. |
| **Client Runtime & UI** | Reference Go binary + original upstream Apple/web UI inspiration. | **Zero Go runtime on clients**: native **SwiftUI** (macOS/iOS), **Jetpack Compose M3** (Android), and **Rust + GPUI** (Windows), all with native `Machines` Mesh UI & QR codes. |
| **iOS Memory Engineering** | Go runtime footprint challenges iOS's 50 MiB `NEPacketTunnelProvider` Jetsam limit. | Purpose-built **Swift + C NEON/`PMULL+EOR3`** core targeting **`<15 MiB`** active memory under heavy loss. |
| **UDP-Blocked Mobile Fallback** | Upstream `v312.25+`/`v313.33` removed `-tcp-listen` (UDP & Fake-TCP only). | **Preserves triple-stack TCP/TLS** + simultaneous `:15300` auto-detect (`look=tls` + `TCP/TLS` + HTTPS masquerade) so sandboxed iOS & non-root Android work on UDP-blocked networks. |
| **Split Routing & Deployment** | General-purpose L3/stream VPN & CLI flags. | Built-in MIT China IPv4 split-routing baseline (`gaoyifan/china-operator-ip`), `noHTTP3` active refusal, Strict Privacy DNS, and hardened one-click `scripts/install-node.sh`. |

---

## Engineering Scope, Trade-offs & Known Limitations

<details>
<summary><strong>Click to expand transparent architectural boundaries (Split-Routing CIDRs, DNS Privacy, Fake-TCP &amp; Unported Features)</strong></summary>

1. **Focused Single-Node + Native Mesh Client (Not Clash / sing-box / Surge)**:
   - Built strictly for `tsubasa` Wire v2 and `tsubasa` Mesh. Does not implement VMess/VLESS/Trojan/Shadowsocks, policy groups, proxy chains, or custom scripting engines.
2. **China IPv4 Split-Routing Baseline & Mobile OS Route Ceilings**:
   - Embedded baseline from [`gaoyifan/china-operator-ip`](https://github.com/gaoyifan/china-operator-ip) (`china.txt`, **MIT License**, `2026-12-24`): **4,111** collapsed IPv4 CIDRs (**285,107,711** IPs).
   - **macOS TUN & Windows WinTun (`<= /32`)**: `4,111 / 4,111` CIDRs (**100%** bypassed in OS routing table).
   - **iOS (`<= /18`)**: `1,102 / 4,111` CIDRs (**98.16%** of IPs bypassed directly; remaining 1.84% safely traverse TUN).
   - **Android 13+ / API 33+ (`<= /19`)**: `1,355 / 4,111` CIDRs (**98.89%** via `excludeRoute`; mitigated further with per-app bypass).
   - **Android 8–12 / API 26–32 (`<= /17`)**: `932 / 4,111` CIDRs (**97.19%** bypassed).
   - Runtime updates validate prefix bounds (rejecting `< /8`, default routes, RFC 1918, loopback, link-local, and CGNAT).
3. **Stateful User-Space TCP Bridge & `noHTTP3` Suppression**:
   - `LocalTCPBridge` terminates TUN TCP flows into native `TsubasaStream`s (Jetsam-capped on mobile; up to 4,096 concurrent streams on macOS/Windows).
   - Suppresses `AAAA` (28) / `SVCB` (64) / `HTTPS` (65) records and sends stateless RFC 9000 QUIC Version Negotiation (`0x1a2a3a4a`, `noHTTP3`) on outbound UDP:443 QUIC Initials by default to keep web browsing on end-to-end BBR streams (toggle **"Allow HTTP/3"** in Settings if desired).
   - IPv4-only exit (`Refuser6` instant IPv6 refusal) + Layer-3 `linkOnly` multicast/broadcast filtering.
4. **Rule Mode DNS Privacy & LAN Behavior**:
   - **261 direct China suffixes** query domestic DNS (`223.5.5.5` / `119.29.29.29`); **61 curated proxy suffixes** resolve exclusively through the encrypted tunnel (`1.1.1.1`).
   - Enable **Strict Privacy DNS** (or Global Mode) if you want zero domestic DNS queries for unlisted domains.
   - TUN Rule Mode filters RFC 1918 replies in `isDirectPublicIPv4` (private dotted corporate domains will not resolve via router DHCP DNS in TUN Rule Mode; scoped Mesh `*.internal` is handled separately).
5. **Transport & Upstream Compatibility Details**:
   - Connecting to a **vanilla upstream `AFK-in-RL/tsubasa v313.33`** server (without this repo's TCP/TLS overlay): use `transport=udp`, `faketcp`, or `faketcp-auto` (or import upstream `-link` / `-link -peers` URIs directly — including SNI-less `look=quic` / `look=tls`).
   - Under traditional `-obfs` mode, setting `sni` (via `--domain` / CA cert) enforces strict outer TLS CA + hostname validation (`insecure=1` never overrides `sni`). Leaving `sni` empty (self-signed mode) skips outer CA verification while inner X25519 + ML-KEM-768 + PSK still authenticates the tunnel; prefer `--look auto`/`--look quic` or `--domain` in production.
   - **Fake-TCP limits**: Supported on Linux Server, macOS Root TUN Daemon, and Windows Admin Service (with user-supplied WinDivert 2.2+ — *may conflict with kernel game anti-cheat*). Sandboxed iOS and non-root Android fall back automatically to UDP (`look=quic`) / TCP (`look=tls` or `TCP/TLS`).
   - **Unported upstream features**: Multi-hop relay chains (`CapCarry` / `CapHops`, `via=`), HTTP/base64 subscription auto-fetch, and IPv6 exit TUN.

</details>

---

## Build from Source

<details>
<summary><strong>Monorepo Layout &amp; Build Commands (Go · Swift · Xcode · Gradle · Rust)</strong></summary>

```text
yamabiko-slugger/
├── packages/
│   ├── TsubasaCore/          # Swift + C ARMv8 NEON/PMULL+EOR3 Wire v2 + Mesh core (iOS + macOS)
│   └── YamabikoShared/       # NodeConfig, tsubasa:// URI codec, Shinkansen themes, Scorecard
├── ios/                      # SwiftUI iOS App + NEPacketTunnelProvider (XcodeGen project.yml)
├── macos/                    # SwiftUI macOS App + MenuBarExtra + YamabikoDaemon + build.sh
├── android/
│   ├── tsubasa-core/         # Pure Kotlin/JVM Wire v2 + Mesh engine + live Go interop tests
│   └── app/                  # Jetpack Compose M3 Android App + VpnService + Quick Settings Tile
├── windows/
│   ├── crates/tsubasa-core/  # Pure Rust Wire v2 + Mesh engine + live Go interop tests
│   ├── crates/yamabiko-daemon/ # Windows Proxy/WinTun/WinDivert daemon + YamabikoService SCM
│   ├── crates/yamabiko-app/  # Rust + GPUI native desktop UI
│   └── installer/yamabiko.iss  # Inno Setup 6 x64 installer
├── third_party/tsubasa/      # Vendored AFK-in-RL/tsubasa (313.90-yamabiko) + TCP/TLS overlay
├── scripts/
│   ├── install-node.sh       # Hardened one-click Linux VPS deployment script
│   └── update-rules.py       # MIT China IPv4 split-routing generator
└── docs/
    ├── server-setup.md       # Self-hosted Linux VPS guide (English)
    ├── server-setup-guide.md # Self-hosted Linux VPS guide (简体中文)
    └── assets/               # Light & dark SVG hero banners
```

```bash
git clone https://github.com/theslugger/yamabiko-slugger.git
cd yamabiko-slugger
```

- **Linux Server (`Go 1.27.5+`)**:
  ```bash
  cd third_party/tsubasa && go test -count=1 ./...
  GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOTOOLCHAIN=local \
    go build -trimpath -ldflags "-s -w" -o tsubasa-tun ./cmd/tsubasa-tun
  ```
- **macOS (`macOS 14+`, `Swift 5.10+`, `Go 1.27.5+`)**:
  ```bash
  (cd packages/TsubasaCore && swift run -c release TsubasaVerify)
  ./macos/build.sh            # Produces macos/dist/Yamabiko-macOS-v3.5.7-<arch>.dmg
  ```
- **iOS (`Xcode 16+`, `xcodegen`)**:
  ```bash
  brew install xcodegen
  (cd ios && xcodegen generate --spec project.yml)
  open ios/Yamabiko.xcodeproj # Create untracked ios/Local.xcconfig for local signing
  ```
- **Android (`JDK 17`, `Android SDK 35`, `Go 1.27.5+`)**:
  ```bash
  cd android && ./gradlew :tsubasa-core:test :app:assembleDebug
  ```
- **Windows (`Windows 10/11 x64`, `Rust stable MSVC`, `Go 1.27.5+`)**:
  ```powershell
  cd windows
  cargo test --locked -p tsubasa-core
  cargo test --locked -p yamabiko-daemon
  cargo build --release --workspace
  ```
  Place official WHQL-signed `wintun.dll` 0.14.1 (`amd64`) + `WINTUN-LICENSE.txt` ([wintun.net](https://www.wintun.net/)) alongside root `LICENSE`, `NOTICE`, and `THIRD_PARTY_NOTICES.md` next to the executables (see [.github/workflows/build-windows.yml](.github/workflows/build-windows.yml)).

</details>

---

## Upstream Attribution & License

### Upstream Attribution & Disclaimer
- **Protocol & reference Go server**: Core protocol design, wire format, congestion control, FEC/HARQ/Mesh algorithms, and vendored Go server under `third_party/tsubasa/` are **Copyright 2026 [AFK-in-RL](https://github.com/AFK-in-RL)**.
- **Native client engines**: `packages/TsubasaCore/` (Swift + C SIMD), `android/tsubasa-core/` (Kotlin), and `windows/crates/tsubasa-core/` (Rust) are derivative native ports of `AFK-in-RL/tsubasa`.
- **Reused Apple icon assets**: `macos/Assets/{logo.png,logo-night.png,mark.png}` and `ios/Resources/Assets.xcassets/AppIcon.appiconset/AppIcon.png` are reused from [`AFK-in-RL/yamabiko`](https://github.com/AFK-in-RL/yamabiko) (Copyright 2026 AFK-in-RL) under PolyForm Noncommercial License 1.0.0. Their inclusion does not imply affiliation, sponsorship, or endorsement.

### License
This repository is **source-available** under the **[PolyForm Noncommercial License 1.0.0](LICENSE)** (`PolyForm-Noncommercial-1.0.0`) — **not** an OSI-approved open-source license.

- **Permitted**: Noncommercial use, modification, and redistribution (personal use, research, hobby projects, educational institutions, charities, public research organizations, and government entities as defined by the license).
- **Commercial use prohibited without separate license**: Any commercial use (including internal business operations or paid VPN/proxy services) requires a separate commercial license from the upstream copyright holder via [AFK-in-RL/tsubasa](https://github.com/AFK-in-RL/tsubasa).
- **Mandatory Notice**: All source and binary redistributions must preserve [LICENSE](LICENSE) (or its URL) and the verbatim notice in [NOTICE](NOTICE):
  > `Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)`

Third-party libraries, drivers (including WireGuard LLC's prebuilt `wintun.dll` under the Wintun Prebuilt Binaries License), and datasets (`gaoyifan/china-operator-ip`, MIT) remain under their respective licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

## Security & Contributing

- **Security vulnerabilities**: Do not open public issues; see [SECURITY.md](SECURITY.md) for private GitHub Security Advisory reporting.
- **Contributing**: See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Core transport protocol changes belong upstream at [AFK-in-RL/tsubasa](https://github.com/AFK-in-RL/tsubasa).
- **Release history**: See [CHANGELOG.md](CHANGELOG.md).
