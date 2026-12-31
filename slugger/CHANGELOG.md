# Changelog

All notable changes to **Yamabiko (`theslugger/yamabiko-slugger`)** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses semantic versioning for client releases alongside vendored `tsubasa` wire-protocol generation versions.

---

## [Unreleased]

---

## [3.5.8] - 2026-12-31

### Fixed — Domain+Port (`host:port`) End-to-End Resolution Across All 4 Clients & Server
- **Windows TUN DNS Deadlock Eliminated**: Pre-resolves primary `server` and `also` domain hostnames ONCE before starting `TsubasaEngine` and `WindowsTunDevice`, starts the engine before installing WinTun default routes & `apply_dns_netsh` DNS hijack, pins exact resolved IPv4/IPv6 bypass routes, allows domain hostnames in `also=`, caches last-known-good IPs for reconnect failover, and adds `bypass_domains` to `PacketDNSInterceptor`.
- **macOS TUN Single Pre-Resolution & Comma-Separated `lookName`**: Resolves primary + `also` domains ONCE in `ControlServer.connect` before `engine.start()` and `utun.setGlobalTUN()` (eliminating GeoDNS/round-robin IP mismatch and post-TUN DNS deadlocks), adds `bypassDomains` to `PacketDNSInterceptor`, updates engine endpoints on network path transitions, fixes `FakeTCPTransport` cover SNI to use `SiteChooser` (never leaking server domain/IP), and validates comma-separated `lookName`.
- **iOS Domain+Port & 29-Site Rotation Fix**: Removed the `PacketTunnelProvider` override that wrote the user's server domain into `lookName` (restoring automatic 29-site Akamai HTTP/3 rotation on domain nodes), added `bypassDomains` to `PacketDNSInterceptor`, and refreshed pre-resolved IPv4/IPv6/NAT64 endpoints into `TsubasaEngine` on Wi-Fi <-> 5G transitions.
- **Android Physical-Network Domain Resolver**: Tracks the active non-VPN physical `Network` (`ConnectivityManager`), resolves primary + `also` domains ONCE via physical `Network.getAllByName` before starting engine & building TUN route exclusions, caches last-known-good IPs across `UDPMultiPath`/`TCPTLSStream`, and adds `bypassDomains` to `PacketDNSInterceptor`.
- **Server `--host <domain|ip|auto>`**: Added `--host` (`YAMABIKO_HOST`) to `scripts/install-node.sh` so self-hosted nodes can export `tsubasa://` share links with a custom domain+port cleanly (`--domain` also applies automatically).

### Changed — QUIC-First Defaults (`look=quic&hello=browser`) With Full-Stack Backward Compatibility
- **Server One-Click Script (`314.03-yamabiko`)**: Default exported universal link now uses QUIC browser mimicry (`look=quic&hello=browser`, auto 29-site Akamai rotation when no custom SNI is specified) while keeping `:15300` simultaneous auto-detection for `look=quic`, `look=tls`, `obfs=tls`, standard `TCP/TLS` + HTTPS masquerade, and Fake-TCP.
- **All 4 Native Clients**: Newly created node templates default to `look=quic` + `hello=browser` (existing saved nodes and imported `obfs=tls` / `look=tls` / `look=none` URIs remain 100% compatible).

### Performance — Android Pure-Native Data-Plane Turbo Overhaul (Zero Regressions, 0 Hz Doze Preserved)
- **UDP 64-Packet RX Burst Batching & Lock-Free Steady-State TX (`UDPMultiPath.kt`, `TsubasaEngine.kt`)**: Removed the per-packet `soTimeout = 0` syscall inside `LookFlowSlot.readLoop()`, upgraded `UDPSocketSlot` and `LookFlowSlot` to `DatagramChannel` + `Selector` (`0 Hz` kernel `epoll_wait` when idle, draining up to `64` datagrams/burst into `handleInboundDatagramBatch` -> single `stateLock` & `StreamConn.receiveBatchOn`), and added a lock-free steady-state TX fast path on `LookFlowSlot`.
- **`MimicDataShaper` ConnID Cache & Zero-Alloc Scratch (`12.0 Gbps` wrap / `63.8 Gbps` unwrap)**: Cached `(sid, pathByte) -> 8B ConnID` and reused ThreadLocal 16B scratch buffers, eliminating per-packet AES-ECB JNI calls and heap allocations under default `look=quic`.
- **Zero-Copy `encodeStreamBatch` + Batch Counter Reservation (`< 0.8 µs/pkt` stack overhead)**: Added `TsubasaSession.reserveSendCounters` + `sealChunkedPreReserved`, `PathEstimator.onSendBatch`, `FrameCodec.splitFieldsInPlace`, and `TsubasaLink.encodeStreamBatch` (1 lock per 64-packet batch, zero intermediate `FrameCodec.buildStreamShort` copy, achieving 96%–98% of raw AES-GCM hardware ceiling).
- **Android TUN 32-Packet `Os.poll`/`Os.read` Burst Batching & `LocalTCPBridge` Coalescing (`YamabikoVpnService.kt`, `LocalTCPBridge.kt`)**: Drains up to 32 outbound TUN packets per `Os.poll` wakeup into a single `eng.pushPackets` batch with coalesced cumulative ACKs and 64 KB upload flushes, keeping 0 Hz Doze sleep, 35 KB C99 NEON FEC, 4064 B MTU, and the 508 KB Binder guard intact.

### Adopted Upstream `tsubasa v313.91` & `v314.03` (`9d26211`) Across Server & All 4 Clients (Zero Regressions)
- **Server (`314.03-yamabiko`)**: Synced `third_party/tsubasa` and `scripts/install-node.sh` to upstream `v314.03` (`9d262116bb47a0c2b657286ba4baf90e4cadc79c`), including `ports=` multi-port listener/client support, `relay/forhost.go` cloud metadata SSRF blocking, `POST /v1/map` remote management guard, and `conf.Parse` secret redaction.
- **Protocol Security, Multi-Port & Stream/FEC Fixes (`PR #90–#98`, `Issue #94`)**:
  - Enforced QUIC-aligned `lastNumber = (1 << 62) - 1` packet number ceiling, repair `off >= pn` clamping, and unsigned `RecvStore.block(pn)` arithmetic across Swift, Kotlin, and Rust.
  - Ported `PR #90` (`tellDue` fast-path), `PR #91`/`#92` (`setBare` duplicate-copy guard preserving incomplete stripes while releasing completed ones), `PR #97` (immediate `sendQ.reset()` on stream reset for lower iOS/Android memory), and `Issue #94` (`IP_BOUND_IF` on macOS Fake-TCP `SOCK_RAW` for side-by-side VPN compatibility).
  - Added `ports=443,8443` URI/config support (max 8 unique UDP ports) with fast multi-port failover, `SiteChooser` `atPort(name, port)` keying + `odd` guard band (preventing single early-cut ports from 24 h blacklisting), and a `<= 12/s` look flow-open storm limiter.
  - Hardened Mesh `Whereabouts` decoding (`port != 0 && (globalUnicast || loopback)`), `reachedAt` filtering (`hostsOwn` cloud metadata + private/CGNAT block), and `403 Forbidden` protection against remote membership mutations.

---

## [3.5.7] - 2026-12-30

### Adopted Upstream `tsubasa v313.71` & `v313.90` (`fbb9523`) Across Server & All 4 Native Clients (Zero Regressions)
- **Server (`313.90-yamabiko`)**: Upgraded `third_party/tsubasa` and `scripts/install-node.sh` to upstream `v313.90` (`fbb9523e5a17727e9043501cdb4fe4652e0b4130`), bringing `CapCredit` (bit 28) / `FieldCredit (0x1a)` proactive in-session QUIC look flow renewal, 3-bucket `trialGate` (`bare`/`veiled`/`looking`), `memory/system_*.go` OS memory sensing, `internal/fec` AVX2/PPC64x LUT acceleration, and `-renew-flows` CLI flag while preserving triple-stack TCP/TLS + HTTPS masquerade + Fake-TCP overlays.
- **Chunked 64-Entry `StreamRecvStore` (`v313.71`) & Conflict-Free Shared `SendBuffer`**:
  - Replaced flat reassembly arrays across Swift, Kotlin, and Rust with 64-entry `RecvBlock` chunks (`allHere` shared singleton + single reusable `spare` block + `whole()`/`rest()`), slashing worst-case memory fragmentation without slowing sequential throughput.
  - Shared each platform's tuned `SendBuffer` dynamically across active uploading streams (`max(cfg.sendBuffer / max(filling, 1), 32 KiB)`), keeping full `4 MiB` (iOS) / `8 MiB` (desktop) single-stream BDP speed while preventing OOM under high concurrent uploads.
- **Zero-Allocation Idle Scanning, Bounded 1-RTT `lull` Stall Recovery & `CapCredit` Flow Renewal (`v313.90`)**:
  - Adopted `PR #83`/`#89` cached stream lists + `owes()` + `still` short-circuiting so receive-only speedtests skip scanning idle streams per packet.
  - Added bounded 1-RTT receive-only stall detection (`lull`, capped at `2s`, resetting strictly to `0` on idle so 0 Hz battery quiescence & Android Doze sleep remain 100% intact).
  - Implemented `CapCredit` (`1 << 28`) + `FieldCredit (0x1A)` + `PathEstimator.lend(from, n)` + `renewFlows` (`Far` cut-count tracking, `flowGoesOn = 800`, zero overhead on healthy links) and comma-separated custom `look-name` with log redaction (`said()`).
  - Adopted `Along` FEC & PMTU `Reach` fixes (`PR #76–#81`): `reachDoubt = 1/8` fast re-probe (`250ms << guesses`), lost-report retry, `Fates.pass` on probes, `AlongSent.pass` + scratch zeroing, oversized repair drop, and `encodeStream` ceiling fallback.
- **Local Network DNS, Dual-Stack `ip=v4,v6` & iOS LAN Mesh / ICMP Fixes**:
  - Routed local-network suffixes (`.lan`, `.home`, `.corp`, `.local`, `.intranet`, `.private`, `.localdomain`, `.home.arpa`) directly to OS/LAN DNS across all 4 clients (honoring Mesh `*.internal` and explicit custom `block`/`proxy` rules first).
  - Added masked dual-stack `ip=10.9.0.0/24,fd09::/64` parsing with matched host offset and Android IPv4->IPv6 fallback for IPv6-only networks.
  - Added `NSLocalNetworkUsageDescription` to `ios/App/Info.plist` so iOS discovers LAN Mesh peers over Wi-Fi without requiring cellular fallback, and added userspace RFC 792 ICMP Echo Reply synthesis in `MeshRuntime` on iOS (`#if os(iOS)`) so macOS/Linux/Windows peers can `ping` iOS Mesh nodes.

---

## [3.5.6] - 2026-12-29

### Added & Improved
- **Upstream `tsubasa v313.70` Alignment (`a871558`)**: Expanded `CapElsewhere` to 29 Akamai look sites, added `Place.Moves` & `Lost` Mesh diagnostics, `Refuse` peer reason propagation, and instant stale-TCP `RST` on tunnel teardown across all 4 clients.
- **Unified Routing Rules Engine (`domain` / `suffix` / `keyword` / `cidr` / `port` -> `direct` / `proxy` / `block`)**: Shared across macOS, iOS, Windows, and Android with interactive rule editors and live rule match tester.
- **Pure-Native Android High-Speed & 0 Hz Doze Overhaul**: Added 35 KB C99 ARMv8 NEON GF(2^8) FEC accelerator (`libtsubasa_gf.so`), raised Android TUN MTU to `4064 B`, added Doze-aware 0 Hz idle quiescence, and preserved the `508 KB` Binder route guard + proxy-whitelist per-app routing.

---

## [3.5.5] - 2026-12-29

### Fixed (Full Upstream `tsubasa v313.33` Mesh Alignment Across macOS, iOS, Windows & Android)
- **Zero-Public-IP NAT / LAN / BitTorrent DHT Rendezvous (`relay/find.go` & `relay/door.go` Parity)**:
  - Fixed Swift (`MeshRuntime.swift`), Windows Rust (`runtime.rs`), and Android Kotlin (`MeshRuntime.kt`) DHT rendezvous to track **active invitations** (`m.invitations(now)`) alongside regular peers, learn reflexive NAT addresses (`seenAddress()`) *inside* BEP 44 `put`'s `say` callback before encoding whereabouts (eliminating the 50-minute first-publish deadlock), and retry on short backoff whenever publish fails.
  - Added local LAN `Near` IPv4 & global IPv6 address discovery (`localDoorPlace` / `atHome`) and concurrent multi-address dialing (up to 4 endpoints, preferring same-router `Near` LAN over Hairpin NAT).
  - Hardened BitTorrent DHT bootstrap against DNS poisoning and slow VPN DNS with parallel 3s-bounded DNS lookup, direct official bootstrap IPv4 fallback seeds (`dht.transmissionbt.com`, `dht.libtorrent.org`, `router.bittorrent.com`, `router.utorrent.com`), and automatic re-bootstrap on `ErrAlone`.
- **Full L3 Mesh Tunneling (ICMP `ping` + UDP + TCP) & Forced 2-Hop Exit (`BY>NAME.internal`)**:
  - Implemented bidirectional `"ip:"` whole-packet streaming (`sendWholePacket` / `deliverWholePacket` with RFC 1624 `adapterIP` <-> `selfInside` rewriting & ICMP Echo Reply acceptance) and lightweight `MeshUDPProxy` (`udp::port` / `udp:host:port` over `MeshDatagramCodec`) in `MeshRuntime.swift` / `MeshManager`.
  - Fixed forced 2-hop relay exits (`BY>NAME.internal`) so `besideToken` talks initiate and strictly route through the requested `BY` relay session instead of falling back to direct `bestSessionLocked`.
  - Wired Mesh Exit (`NAME.internal` & `BY>NAME.internal`) end-to-end into **macOS TUN & Mesh-only modes** (`ControlServer.swift`, `UTUNDevice.swift`) and **iOS Extension TUN & Mesh-only modes** (`PacketTunnelProvider.swift`), including DNS-over-Exit through `PacketDNSInterceptor`.
- **iOS / macOS Extension Binding, Sandbox Integrity & Live UI Polling**:
  - Bound iOS `MeshDoor` UDP sockets to the active physical interface (`en0` / `pdp_ip0` via `IP_BOUND_IF`/`IPV6_BOUND_IF`) so Mesh & DHT never loop through VPN `utun`.
  - Eliminated iOS Main App <-> Extension Mesh sandbox split-brain in `VPNManager.swift` (single authoritative Mesh state in Extension with read-only display cache) and stopped macOS GUI from spawning a duplicate `localMeshManager` when `YamabikoDaemon` is installed.
  - Added 2-second live status polling while viewing `Machines` (`MacMachinesView.swift` & `MachinesView.swift`) and fixed `TalkBox` idle reaper stream-count tracking (`StreamConn.activeStreamCount`).

---

## [3.5.4] - 2026-12-29

### Performance & Memory (iOS & macOS Swift 500–790+ Mbps Bidirectional Data-Plane Overhaul)
- **Eliminated Swift `StreamOrder` CoW Bottleneck (`51.4%` CPU Savings)**:
  - Converted `StreamOrder` from a value `struct` to a reference `final class` with `O(1)` amortized `topsHead` compaction in `StreamTally.swift`, removing ~196 KB/packet Swift Dictionary copy-on-write `memmove` stalls on every inbound packet.
- **Zero-Copy Crypto, Mimicry, Obfuscation & Wire Parsing**:
  - Switched `TsubasaCrypto.openPacket` to pass contiguous `UnsafeRawBufferPointer` slices directly into `CryptoKit` `AES.GCM.SealedBox` / `AES.GCM.open` (eliminating `55%` `Data.SubSequence` byte-loop overhead) and added batch counter sealing (`sealBatchWithCounters`, 1 lock per 64-packet batch).
  - Rewrote `MimicDataShaper` (`wrap`/`unwrap`) to use stack-allocated `withUnsafeTemporaryAllocation` + direct `AESBlockCipher.encryptBlock` + cached `(sid, pathByte)` 8-byte QUIC connection IDs (**3.70× faster wrap**, **2.46× faster unwrap**, single allocation per packet).
  - Removed per-packet heap allocation in `ShortObfuscator` (**1.75× faster**, >51 Gbps single-core) and added zero-copy fast paths in `Frame.swift` (`splitFields` / `parse` / `buildStreamShort`), `StreamWire.swift`, and `PacketDNSInterceptor` (zero-lock / zero-copy skip for TCP bursts).
- **Double-Buffered Parallel TX Pipeline & Batched Lock Amortization**:
  - Added single-batch double-buffered async `txQueue` (`maxInFlightTxBatches = 1`, `autoreleaseFrequency: .workItem`) in `TsubasaEngine` so mimicry wrapping + `Darwin.send` run on a second ARM64 core in parallel with `StreamConn` without UDP micro-burst tail drops (`4×` fewer lost packets, `2.6×` fewer FEC repairs).
  - Added batched `onSendBatch` (`Estimator`), fast-path `encodeStreamBatch` (`TsubasaLink`), `UDPSocketSlot.sendBatch` (`UDPMultiPath` — 1 lock per 64 packets, RX drain `128 -> 256`), hoisted `StreamConn` send-loop snapshots & scratch buffers, and deferred `cond.broadcast()` to end-of-batch.
- **iOS `NEPacketTunnelFlow` 4064-Byte High-Speed `utun` & 54× Fewer Bridge ACKs**:
  - Raised default iOS `utun` MTU from `1280` to `4064` (`4096 - 32B` Darwin mbuf sweet spot -> `LocalTCPBridge` TCP MSS `4012 B`, **3.27× fewer `NEPacketTunnelFlow` XPC transfers**), paired with RFC 1191 ICMPv4 PTB (`1280 B`) for non-bridged DF=1 UDP and TCP SYN MSS clamp (`1240 B`) for TCP/TLS fallback.
  - Coalesced per-burst pure ACKs (**54× fewer upload ACK packets** through `NEPacketTunnelFlow`) and upload bytes in `LocalTCPBridge`, batched `pumpStreamToOS` into a single `readChunkAndState` lock per burst, single-lock `interceptOutbound`, 64-bit unaligned checksum, and raised iOS local TCP window/in-flight to `2 MiB`.
- **iOS Anti-Jetsam Upload Cap (`< 50 MiB` Guarantee)**:
  - Raised iOS flow-control windows (`connWindow = 32 MiB` unlocking full `8 MiB` single-stream server `fairShare`, `streamWindow = 16 MiB`) while introducing an iOS-only `iosMaxInFlightBytes = 14 MiB` cap (`iosRecvCapLimit = 16 MiB`, `iosDefaultSendBuffer = 4 MiB`, `autoreleaseFrequency: .workItem` on all data-plane queues) so BBR Startup overshoot never triggers Apple's 50 MiB Network Extension Jetsam limit.

---

## [3.5.3] - 2026-12-29

### Fixed
- **Android `LinkProperties` Async Binder Overflow (`VPN` Icon Missing & Rule-Mode Traffic Going Direct)**:
  - Restored Android 13+ CN `excludeRoute` cap to `<= /19` (`1,357` routes = 98.89% CN IPv4, ~252 KB parcel) and Android 8–12 to `<= /17` (~1,450 complement routes, ~270 KB), keeping `LinkProperties` well under Android's hardcoded `508 KB` (`BINDER_VM_SIZE / 2`) `oneway` async Binder IPC ceiling so `SystemUI` always shows the `VPN` status icon and `Netd` applies VPN/per-app rules cleanly (fixing the `v3.5.1`/`v3.5.2` regression where 4,109 routes ~800 KB silently overflowed async Binder).
  - Added an automatic route-budget fallback ladder (`<= /19 -> <= /16 -> LAN-only`) around `VpnService.Builder.establish()`, added `com.twitter.android.lite` to `CommonProxyApps`, and replaced Android `writeQueue.poll(200ms)` & `TCPTLSStream` `pulseOutQueue.poll(250ms)` with pure blocking `take()` for 0 Hz idle writer threads.

### Performance, Power & Memory (iOS Extreme Tuning)
- **Extreme Speed & Lower Active CPU**:
  - Eliminated per-packet heap allocations for `header` (`Data`) and `nonceBytes` (`[UInt8]`) in `TsubasaCrypto.sealInternal()` and `openPacket()` via stack-allocated `withUnsafeTemporaryAllocation` and single-allocation contiguous wire output.
  - Added a zero-copy whole-chunk fast path in `StreamByteQueue.read(maxBytes:)`, pre-cached `0...32` `[NSNumber]` protocol arrays in `PacketTunnelProvider.writePacketsToFlow`, and raised `LocalTCPBridge.maxSegsPerBridgeTurn` (`32 -> 64`, still chunked `<= 32` per Darwin `utun` write) to double multi-stream Speedtest throughput.
- **Extreme 0 Hz Power Efficiency**:
  - Suspended `TsubasaEngine`'s `keepaliveTimer` to `.distantFuture` during `CapBack` 0-stream `mayRest` idle (auto-rearmed on next real packet), relaxed `LocalTCPBridge` idle sweep from `30s` to `120s` (`leeway: 15s`), and froze `LocalTCPBridge` during Apple NE `sleep()`.
- **Anti-Jetsam Memory Safety (`< 50 MiB` Ceiling)**:
  - Wired real `DispatchSource.makeMemoryPressureSource` (`.warning` / `.critical`) in `PacketTunnelProvider` to proactively clear DNS cache and trim idle/oversized `StreamConn` & `LocalTCPBridge` buffers.
  - Added automatic post-speedtest idle memory reclamation (`trimMemory` on 5.5s idle & `handleSleep()`), tightened `iosRecvCapLimit` (`22 MiB -> 18 MiB`), restored iOS `excludedRoutes` to `<= /19` (`1,357` routes, halving XPC/ObjC route refresh overhead), and tuned iOS UDP socket buffer ladder to `2 MiB`.

---

## [3.5.2] - 2026-12-28

### Fixed
- **iOS Cellular Data (4G/5G) UDP Connectivity (`PacketTunnelProvider` + `UDPMultiPath`)**:
  - **IPv6-Only NAT64 Synthesis & Route Loop Fix**: Pre-detects carrier NAT64 synthesis (`getaddrinfo(ipv4_literal, AF_UNSPEC)` before `setTunnelNetworkSettings` installs `utun`'s `10.9.0.42` IPv4 address), excludes `64:ff9b::/96` (RFC 6052), `64:ff9b:1::/48` (RFC 8215), and carrier-specific PREF64 NAT64 IPv6 targets from `ipv6.includedRoutes = [::/0]` so `Refuser6` never blackholes UDP peers, and synthesizes RFC 7050 `ipv4only.arpa` / `64:ff9b::/96` addresses on Wi-Fi -> IPv6-only 5G handoff.
  - **Physical Outbound Interface Binding (`IP_BOUND_IF` / `IPV6_BOUND_IF`)**: Captures the active physical interface (`pdp_ip0` / `en0`) via `NWPathMonitor` before starting the tunnel and on every path update, binds POSIX UDP sockets directly to the physical interface with automatic unbound fallback on transient handoffs, clears stale `ResolvedAddress` cache on network switches, and adds `100.64.0.0/10` (RFC 6598 Cellular CGNAT) to iOS `privateLANs`.
  - **Low-MTU Cellular `EMSGSIZE` DF Recovery**: Automatically clears `IP_DONTFRAG`/`IPV6_DONTFRAG` and retries once whenever a low-MTU cellular/CLAT path returns `EMSGSIZE` during Chrome 159 QUIC mimicry, ML-KEM-768 PQ handshakes, or regular UDP transmission.
- **Windows App, Window, System Tray & Installer Icon (`windows/`)**:
  - Added multi-resolution `windows/assets/yamabiko.ico` (`16/24/32/48/64/128/256` RGBA PNG frames) and embedded it as Win32 resource ID `1` into `Yamabiko.exe` via `windows/crates/yamabiko-app/build.rs` (`winresource`), fixing missing icons in File Explorer, Desktop shortcuts, Start Menu, Task Manager, and Uninstall entries.
  - Applied `WM_SETICON` (`ICON_BIG` & `ICON_SMALL`) to the GPUI main window HWND (`win_platform::apply_window_icon`), loaded resource ID `1` directly in the Windows system tray (`Icon::from_resource`), and configured `SetupIconFile` in `windows/installer/yamabiko.iss`.

### Changed
- **Android Per-App Split-Routing Flipped to Proxy Whitelist by Default (`仅代理勾选`)**:
  - Switched Android Rule Mode per-app routing default from domestic-app blacklist (`addDisallowedApplication`) to **proxy whitelist (`addAllowedApplication`)** backed by curated `CommonProxyApps` (~95 international browsers, Google Play/GMS, AI, social, media, and dev apps) so all unselected domestic and unknown apps stay 100% natively direct at the kernel UID level with zero missed-app leakage.
  - Preserved an optional **`绕过勾选`** (`BYPASS_SELECTED`) toggle for power users, added `全部 / 已选 / 推荐` filter chips, `显示系统应用` toggle, `恢复推荐 / 清空` quick actions, single-reconnect apply on dialog close, and a zero-installed-app guard preventing accidental full-device fallback.
  - Added Chinese OEM `com.android.permission.GET_INSTALLED_APPS` permission support (`MIUI/HyperOS`, `ColorOS`, `OriginOS`, `HarmonyOS`), automatic silent "blank-pass" detection when a ROM restricts reading installed apps, inline guidance banners with 1-tap runtime prompt & System Settings deep link, automatic refresh on resume, and manual package-name entry fallback.

---

## [3.5.1] - 2026-12-28

### Mobile Split-Routing Rules Parity (iOS & Android) + Unified 4-Platform Rules Refresh
- **Expanded China IPv4 Coverage on Mobile**: Refreshed `gaoyifan/china-operator-ip` (`2026-12-28`, 4,109 collapsed CN IPv4 CIDRs) and upgraded mobile OS route tables with automatic route-budget guards (`maxRoutes`):
  - **Android 13+ (API 33+)**: Upgraded `excludeRoute` from `<= /19` (1,355 routes, 98.89%) to **100% full 4,109 CN CIDRs** (desktop parity, guarded `<= 5,500`).
  - **iOS (`NEPacketTunnelProvider`)**: Upgraded `excludedRoutes` from `<= /18` (1,102 routes, 98.16%) to **`<= /22` (~2,830 routes, 99.84% China IPv4 coverage**, guarded `<= 3,000` for Jetsam/XPC safety).
  - **Android 8–12 (API 26–32)**: Upgraded complement routes from `<= /17` (97.19%) to **`<= /20` (99.29% coverage)**, guarded `<= 2,200` CN CIDRs.
- **Unified Domain Rules (`304` Direct / `219` Proxy across Swift, Kotlin, Rust)**: Single-source generated `proxyDomainSuffixes` (`61 -> 219`) and `directDomainSuffixes` (`267 -> 304`) via `scripts/update-rules.py`, adding major speedtest (`speedtest.net`, `ooklaserver.net`, `fast.com`, `speed.cloudflare.com`), AI, dev/cloud, streaming, and community domains so Rule Mode speedtests never mis-resolve via domestic DNS.
- **Strict Privacy DNS & Custom Domain Overrides on Mobile**: Exposed **Strict Privacy DNS** toggle and **Custom Direct/Proxy Domain Rules** editor (precedence: custom proxy > custom direct > built-in) in iOS `SettingsView` and Android `SettingsScreen`, fixed Android `YamabikoVpnService` ignoring `strictPrivacyDNS` in Rule Mode (and wired `YamabikoTileService`), and expanded Android `CommonBypassApps` (`87 -> 128` apps).

### Mobile Speedtest & High-BDP Throughput Optimization (iOS & Android)
- **iOS Jetsam-Safe High-BDP Tuning**: Raised iOS `StreamConfig` defaults from `6 MiB conn / 4 MiB stream / 1 MiB send` (previously capping 200 ms upload at ~40 Mbps) to **`16 MiB conn / 8 MiB stream / 4 MiB send`** (`iosRecvCapLimit = 22 MiB`, preserving ~16+ MiB headroom below Apple's 50 MiB Jetsam ceiling), doubled iOS `LocalTCPBridge` windows (`512 KiB -> 1 MiB`) and per-flow turn burst (`16 -> 32`, filling Darwin's 32-pkt `utun` batch per turn), and raised iOS UDP `SO_RCVBUF`/`SO_SNDBUF` ladder to request `4 MiB` first.
- **Android Desktop-Parity Throughput Tuning**: Raised Android `StreamConn` bounds to desktop parity (**`32 MiB conn / 8 MiB stream (streamTop = 16 MiB) / 8 MiB send`**), upgraded Android `LocalTCPBridge` (`2 MiB` windows, `64` per-flow / `128` per-turn burst, **batched inbound OS packet coalescing** eliminating 20k+ per-packet executor submissions/sec), raised `YamabikoVpnService` TUN write queue (`1024 -> 4096`) with `drainTo(batch, 64)`, raised UDP socket buffers (`1 MiB -> 4 MiB`), eliminated extra per-packet `ByteArray` copies in `TsubasaCrypto.seal`, and added a zero-list single-stream RX fast path in `TsubasaEngine`.
- **Desktop TUN Bonus**: Raised macOS & Windows `LocalTCPBridge` windows to `2 MiB` and synced expanded `219`-domain proxy rules to macOS and Windows.

---

## [3.5.0] - 2026-12-28

### Full Upstream `v313.33` Parity Across Server & All 4 Native Clients (Swift, Kotlin, Rust)
- **Server (`313.33-yamabiko`)**: Upgraded vendored `third_party/tsubasa` and `scripts/install-node.sh` to upstream `AFK-in-RL/tsubasa v313.33` (`58b7241`), bringing `CapElsewhere` (bit 22) spare-port escape + per-flow look site mirroring, 8 MB stranger memory cap (down from 1.1 GB), upload/download ACK queue separation, PR #60/#61 stream CPU optimizations, and security fixes for `CVE-2021-3773`, `CVE-2024-3661` (TunnelVision), `CVE-2019-14899`, and TCP `-control` privilege reduction, while preserving simultaneous TCP `:15300` `StreamTLS` (`look=tls` + `TCP/TLS` + HTTPS masquerade) and triple-stack `-faketcp-listen`.
- **`CapElsewhere` + 16-Site Automatic Blocked-SNI Rotation**: Added `CapElsewhere` (`1 << 22`, `allCapabilities = 0x007D_9199`, `+CapAlong = 0x007F_9199`), hybrid reply `fieldSpare` (`tag = 6`) spare-port parsing, and upstream's exact 16-site HMAC-SHA256 deterministic site chooser (`SiteChooser` / `relay/sites.go`) across Swift, Kotlin, and Rust — allowing `look=quic` and `look=tls` with empty `sni=` and rotating away from cut-off cover domains automatically.
- **Simultaneous Upload/Download ACK Separation & Stream CPU Optimizations**: Ported `PROTOCOL.md` §5.3 `<3200 B / 250 ms` link report pacing, BBR `back`/`unheard` return-path queue separation (`cwnd() = out() + unheard()`), stream `reportsQueue()` + pure-ACK `spoken` pacing, and PR #60/#61 O(1) FIFO `forgotten` stream expiry across Swift, Kotlin, and Rust.

### Full Official Upstream `AFK-in-RL/tsubasa` Link & Subscription Import Compatibility
- **SNI-less `v313.33` Links & Exact `subscribe.go` Defaults**: All 4 clients now accept official `look=quic` / `look=tls` links without `sni=`, never inject legacy `15000-15999` port-hopping when `hop=` is omitted, respect omitted `obfs=` as disabled obfuscation, persist `hello=browser` across all 4 stacks, split dual-stack `ip=v4,v6` cleanly, support bare IPv6 in `also=`, strip `-link -peers` `<name>  tsubasa://...` prefixes, clearly reject unsupported `via=` relay chains, and support **multi-line and Base64 subscription batch import** directly in the import dialog.

### Consolidated 3-Mode Server Deployment Script (`scripts/install-node.sh` / `yamabiko-node`)
- **One Script, Three Seamless Modes**: Unified server management into `scripts/install-node.sh` (auto-installing `yamabiko-node` to `/usr/local/bin/yamabiko-node`):
  1. **Default Full-Featured One-Click (`curl ... | sudo bash` or `--yes`)**: Enables UDP `:15300` + port-hop `15000-15999` + TCP `:15300` auto-detect + **Fake-TCP auto** (`:443` if free, else `:15301`) + `-look-site www.fastly.com:443` + `-firewall` out of the box.
  2. **Interactive Chinese Management Menu (`sudo yamabiko-node` / `--menu`)**: 9-item TUI menu for full install, 2-second Fake-TCP toggle (`--apply`), SNI/look switching, port/cert management, Mesh setup, status, 3-format links (universal / Fake-TCP / official upstream `v313.33`), 0.2s live reload upgrade, and full uninstall.
  3. **AI Agent / Automation Headless CLI (`--yes`, `--apply`, `--json`, `--no-faketcp`)**: Zero prompts, ~2s config-only `--apply` without Go recompilation, and pure structured JSON on `stdout` (`--json`, redirecting build/setup logs to `stderr`).

---

## [3.4.1] - 2026-12-27

### Fixed
- **iOS Domain-Host Node Support (`PacketTunnelProvider`)**: Pre-resolve domain-name server endpoints (and `also=` fallback domains) into IPv4/IPv6 literals **before** calling `setTunnelNetworkSettings`, passing a guaranteed IP literal to `NEPacketTunnelNetworkSettings(tunnelRemoteAddress:)` (fixing iOS rejection of hostnames) and handing the resolved IP config to `TsubasaEngine` so neither Global mode nor Rule mode deadlocks DNS through a half-open TUN, while preserving explicit `tcpSNI` / `lookName`.
- **Apple Reconnect DNS Resilience & `faketcp-auto` + `look=tls`**: Added a thread-safe last-known IP fallback cache in `UDPMultiPath.swift` (`ResolvedAddress.resolve`) for domain nodes during TUN reconnects, wired the missing `look=tls` direct-TCP guard in `TsubasaEngine.swift` (`case "faketcp-auto"`), and updated Apple UI cover-domain placeholders to non-Cloudflare `www.fastly.com`.
- **Server `look=tls` Auto-Detection & Non-Cloudflare Installer**: Includes `bd4d9c1` simultaneous TCP `:15300` `StreamTLS` auto-detection (`look=tls` + standard `TCP/TLS` + HTTPS masquerade), non-Cloudflare default SNI `www.fastly.com` (`--sni`) in `scripts/install-node.sh`, and modernized bilingual GitHub README/SVG banners/templates.

---

## [3.4.0] - 2026-12-27

### Upstream `v313.05` Protocol Parity Across All 4 Native Clients (Swift, Kotlin, Rust)
- **1-RTT Post-Quantum Handshake (`InPieces` / `CapPQ`)**: Implemented fragmented ML-KEM-768 + X25519 1-RTT client/server handshakes (`InPieces` datagram splitting/reassembly with `HelloCache` / `HellosCache` replay defense) while keeping reliable TCP/TLS stream handshakes unfragmented and backward-compatible with `v312.25` servers.
- **`CapAlong` Streaming UDP FEC + `LinkFates` / `PathReach`**: Ported continuous sliding-window streaming UDP FEC (`CapAlong`), per-datagram fate tracking (`LinkFates`), and path reachability probing (`PathReach`) alongside `Cap312` multi-path stream striping across `packages/TsubasaCore`, `android/tsubasa-core`, and `windows/crates/tsubasa-core`.
- **24-Hour `CapWaits` + `KeepOver` Session Lifecycle**: Negotiated `CapWaits` (bit 18) 24-hour idle stream retention and `KeepOver` seamless state preservation across Swift, Kotlin, and Rust.
- **PR #45 Chrome 159 Browser Mimicry (`-look quic` / `-look tls`)**: Updated Chrome QUIC/TLS ClientHello fingerprinting to Chrome 159 with independent `0x001d` X25519 key shares and valid X25519 ECH `enc` encapsulation (with `<=312.25` fallback compatibility) plus wire-adaptive `obfs.prefix=""` (`ModePlain` on UDP, `ModeTLS` on Fake-TCP).
- **ARMv8 `PMULL+EOR3` GF(256) SIMD & Windows Fake-TCP `v313`**: Added ARMv8 `PMULL`+`EOR3` accelerated GF(256) kernels (`CTsubasaGF` on Apple silicon / iOS) and upgraded Windows optional user-supplied WinDivert Fake-TCP to `v313` framing (keeping `WinDivert.dll`/`.sys` strictly unbundled).

### Full Native Mesh Engine (`CRDT` / `DHT` / 1-Hop Blind Relay / `*.internal` / Remote Mgmt) & `Machines` UI
- **Native Zero-Go Mesh Core (Swift, Kotlin, Rust)**: Implemented bit-exact Go `v313.05` Mesh wire compatibility (`tsubasa-{net,owner,join,share,cert}:`), Ed25519 owner/node certs & pairwise X25519+HKDF-SHA256 PSKs, deterministic rank-ordered `settle()` CRDT (privilege capping, `-2/-3` name dedup, 24h single-machine invites, scoped guest shares with 2-relay cap, cascading `putOut` revocation + 60-day tombstones), deterministic `10.a.b.c` Inside IPv4 allocation, daily-rotating Ed25519+AES-256-GCM DHT `Whereabouts`, read-only BEP 5 / BEP 43 (`2:roi1e`) / BEP 44 BitTorrent DHT client (`/24` Sybil cap, reflexive `seen()` voting), single lazy UDP `MeshDoor` with random knocks, `FieldHave`/`FieldFrom` reflexive consensus, strict 1-hop `TypeVia` blind relay, bidirectional `StreamConn` talks, and `NAME.internal` / `BY>NAME.internal` exit switching.
- **Scoped `*.internal` DNS, OS Integration & Network Recovery**:
  - **macOS**: `/etc/resolver/internal` + `search.internal` (`# yamabiko` guarded), Mesh-only `utun` support, gateway-change route recovery, and authenticated `/mesh` IPC.
  - **iOS**: `PacketTunnelProvider` Mesh-only mode (`matchDomains = ["internal"]`), full/rule mode carving `10.a.b.c/32` out of `10.0.0.0/8` exclusion, `searchDomains = ["internal"]`, and strict Jetsam caps (`1 MiB` conn / `512 KiB` stream / 60s idle talk reaper).
  - **Android**: `YamabikoVpnService` classic + Mesh overlay & Mesh-only `Direct` mode, `addSearchDomain("internal")`, `10.x.y.z` / `Behind` TUN routes, `VpnService.protect()` on `MeshDoor`, and `tsubasa-join:` / `tsubasa-share:` intent filters.
  - **Windows**: `yamabiko-daemon` NRPT `.internal` registry rule (with GPO guard & clean teardown), `NotifyRouteChange2` / interface-change recovery, `YamabikoService` boot-start SCM hardening, and authenticated `/mesh` + `/service/boot` IPC.
- **Native `Machines` UI (`macOS`, `iOS`, `Android`, `Windows`)**: Added `Machines` (`机器` / `设备`) tab across SwiftUI (macOS & iOS), Jetpack Compose Material 3 (Android), and `gpui` (Windows) with onboarding Create + one-time `tsubasa-owner:` backup prompt, Join/Share deep links & QR code generation (CoreImage on Apple, pure-Kotlin/pure-Rust ISO 18004 QR encoders on Android/Windows), live peer status/RTT/direct-vs-relayed board, Exit picker (`Direct` / `NAME.internal` / `BY>NAME.internal`), DHT `find` toggle, and Remote Linux Node Inspector (`Things`, flows, logs, 60-second `tryAfar` trial settings/update rollback, restart, and cascading revoke).

### Linux Server (`313.05-yamabiko`) & Hardened `scripts/install-node.sh`
- **Vendored `third_party/tsubasa` Upgraded to `v313.05` (`14fe23b`, `313.05-yamabiko`)**: Full `v313.05` server/mesh/kernel Fake-TCP upgrade with preserved TCP/TLS triple-stack overlay (`-tcp-listen`, bounded HTTP masquerade, `RunDualUDPFakeTCPServerWith` / `RunTripleTunServerWith`), PR #45 Chrome 159 `tlslook_stream.go`, `anew` `SIGHUP` + `Hold()`/`GoOn()` 0.2s live seamless reloads, custom-fork `-update` / `/v1/update` guard, and `interopserver -mesh`.
- **Simultaneous TCP `:15300` Auto-Detection (`look=tls` + `TCP/TLS` + HTTPS Masquerade)**: Added `StreamTLS *tls.Config` in `relay/stream.go` so a single raw TCP `:15300` listener under default `--look auto` peeks and accepts Chrome 159 `look=tls` (`oneKey=true` and `oneKey=false`), standard `TCP/TLS` (`CapPQ`), and active HTTPS probes (bounded HTTP masquerade) simultaneously while preserving 0.2s `Hold()`/`GoOn()` live reloads.
- **Non-Cloudflare Default SNI (`www.fastly.com`) & Installer (`scripts/install-node.sh`)**: Replaced legacy Cloudflare cover defaults with live-verified non-Cloudflare **`www.fastly.com`** (`--sni www.fastly.com` shorthand, `--look-site www.fastly.com:443`, self-signed CN `www.fastly.com`, TLS 1.3 + HTTP/3 `X25519MLKEM768`), added `--mesh`, `--mesh-join`, `--mesh-new`, `--out`, `--firewall` / `--no-firewall`, `systemctl reload` 0.2s live upgrade fast path, hardened systemd sandboxing, and `porthop.nft` (`nat prerouting priority -92` + `filter prerouting -150` `stranger` rate-limit). Fixed `configure_porthop_service` to validate `porthop.nft` with `nft -c -f` against a unique scratch table name (`tsubasa_hop_chk_$$`) so upgrading hosts with an active `priority -100` `inet tsubasa_hop` table never mis-fail validation or fall back without `stranger`.
- **Public GitHub Presentation, Bilingual Docs & Templates**: Added adaptive light/dark geometric SVG hero banners (`docs/assets/banner.svg`, `docs/assets/banner-dark.svg`), redesigned `README.md` and `README.zh-CN.md` with a 6-point capability grid, Mermaid architecture diagram, copy-paste one-liner deployment, 3-step `Machines` Mesh quick start, and upstream comparison table, refreshed `docs/server-setup.md` / `docs/server-setup-guide.md` for `v3.4.0` (`313.05-yamabiko`), and updated `.github/ISSUE_TEMPLATE/*` and `.github/PULL_REQUEST_TEMPLATE.md`.
- **Versioning**: Bumped client releases to **`3.4.0`** (`3.4.0-swift`, `3.4.0-kotlin`, `3.4.0-rust`, build/versionCode **`38`**) and server baseline to **`313.05-yamabiko`**.

---

## [3.3.2] - 2026-12-27

### Multi-Path `Cap312` High-Loss Stability & Deadlock Fixes (Swift & Windows Rust)
- **Swift `Cap312` `fWays` (`0x13`) Relative Encoding & Inbound Decoding (`packages/TsubasaCore`)**: Fixed `StreamArrivals.waysEntries()` to filter strictly `o.below > settled` and encode relative `short = top + 1 - o.below` matching Go `tally.go`, implemented inbound `fWays` decoding (`readWays` / `passed(path:)` / `flying(_:)`), and fixed `settleDue()` multi-path deadline tracking to prevent 0 ms timer spin.
- **Swift Per-Packet Multi-Path Receive Batching (`TsubasaLink` / `TsubasaEngine` / `StreamConn`)**: Added `TsubasaLink.decodeWithPath(_:)` and `StreamConn.receiveBatch([(path, data)])` so mixed-path datagram batches preserve each packet's authenticated header `path` instead of clobbering the batch with `lastStreamReceivePath()`.
- **Swift & Windows Rust `onRepair` `uncut -> halve()` Stripe Deadlock Fix + Go-Exact Multi-Path `setsBelow` / `setFits`**: Fixed the critical high-loss FEC stripe deadlock where an `uncut` receive set transitioned to a halved stripe without clearing stale `k`/`repairs` (`if set.uncut && !f.uncut && !f.brief`), aligned `setsBelow` per-path/per-kind (`brief`) eviction + `setFits` bounds (`first < sets[0].first`), per-stripe `set.path`/`set.next`/`gap` tracking, late-repair storage past `maxRecvSpan`, and per-repair `rep_paths` flight accounting with upstream Go `v312.25` in both Swift (`packages/TsubasaCore`) and Windows Rust (`windows/crates/tsubasa-core`). (Android Kotlin audited and confirmed already at bit-exact Go parity.)
- **iOS `NEPacketTunnelProvider` 50 MiB Jetsam Memory Cap Tightening (`#if os(iOS)`)**: Tightened iOS `StreamConfig` defaults to `connWindow = 6 MiB`, `streamWindow = 4 MiB`, `maxRecvSpan = 32768`, `maxRecvSets = 512`, and capped `recvCap <= 14 MiB` (while preserving macOS desktop defaults at `32 MiB / 16 MiB / 68 MiB`) to prevent Jetsam OOM kills under heavy loss while sustaining >200 Mbps at 230 ms RTT.
- **Regression Coverage (4-Path 230 ms / 35% Loss)**: Added unit and live Go `v312.25-yamabiko` multi-path lossy interop regression tests across `TsubasaCoreTests`, `TsubasaVerify` (including 4-path 30% bidirectional loss `Cap312` streams), and `tsubasa-core` (`on_repair_uncut_to_halved`, `v312_ways`, and `v312_multipath_interleaved_stripes_sets_below_no_deadlock`).
- **Versioning**: Bumped client releases to **`3.3.2`** (`3.3.2-swift`, `3.3.2-kotlin`, `3.3.2-rust`, build/versionCode **`37`**).

---

## [3.3.1] - 2026-12-26

### Windows WinDivert Fake-TCP & Daemon Control
- **Full Windows WinDivert Fake-TCP Wiring (`FakeTcpTransport`)**: Wired `WinDivertSocket` (`faketcp_win.rs`) through `FakeTcpTransport` (`tsubasa-core/src/transport/faketcp.rs`) into `TsubasaEngine` and `yamabiko-daemon` with peer-RST `FakeTcpDisconnectGate` + backoff reconnect, failover silence watchdog, `AutoWire` (`faketcp-auto`) v312, graceful fallback to UDP / TCP-TLS when non-elevated or when user-supplied WinDivert is absent, and deterministic loopback/mock `FakeTcpDialer` tests. **WinDivert binaries remain strictly unbundled** (users supply their own official WHQL-signed WinDivert 2.2+).
- **Live HTTP/3 Toggle (`POST /http3`)**: Wired live `POST /http3` control endpoint and Windows UI toggle so **"Allow HTTP/3"** updates active TUN sessions without reconnecting.

### Cross-Platform IPv6, `obfs=off`, Upstream `-link` & Protocol Parity Fixes
- **IPv6 `URLComponents` & `/128` TUN Bypass Pinning**: Fixed bracketed IPv6 host round-tripping in `tsubasa://` URI parsing/export (`URLComponents` / `ServerEndpoint`) and added primary + `also=` IPv6 `/128` (alongside IPv4 `/32`) TUN bypass route pinning across iOS (`PacketTunnelProvider`), macOS (`UTUNDevice`), Android (`YamabikoVpnService`), and Windows (`tun_win.rs`).
- **`obfs=off` / `obfs=none` UI & Upstream `-link` `portHop` Fixes**: Fixed `obfs=off` (and Android `obfs=none`) handling in URI parsers and node editors across platforms, and fixed upstream `-link` `hop=off` / `portHop` import & serialization compatibility.
- **Swift Protocol & Probe Refinements (`packages/TsubasaCore`)**: Aligned Swift `Calibrator` with upstream `PROBE(gen=0)` and `look()` / `watched()`, wired `Cap310` / `fAgain (0x12)` in `StreamConn`, added non-reentrant nested FEC guards in `TsubasaLink`, and stripped `CapBack` on throwaway `NodeProbe` `look=quic` latency probes so servers never retain probed sessions as `comesBack` at rest.
- **Android `TCPTLSStream` Capability Alignment**: Aligned Android `TCPTLSStream` mimic capabilities (`CAP_PQ | CAP_310 | CAP_312`) and confirmed `CAP_BACK` is only announced on `look=quic` UDP paths across all native clients.

### Linux Server (`0fcb1e0` / `312.25-yamabiko`) & Installer Hardening
- Synced vendored `third_party/tsubasa/` and `scripts/install-node.sh` (`TSUBASA_COMMIT=0fcb1e0`) to upstream `AFK-in-RL/tsubasa` `0fcb1e0` post-`v312.25` optimizations: zero-allocation FEC block recovery, Stream tally/stripe/report refinements, and `briefFlight` interactive stripe pacing.
- Added bounded write timeouts in `streamconn/streamconn.go` to prevent stalled TCP/TLS peers from pinning relay writers, and hardened `scripts/install-node.sh` `--upgrade` handling.
- **Versioning**: Bumped client releases to **`3.3.1`** (`3.3.1-swift`, `3.3.1-kotlin`, `3.3.1-rust`, build/versionCode **`36`**).

---

## [3.3.0] - 2026-12-25

### Upstream `v312.25` Protocol Core (`Cap312`, `CapBack` & Wire Interop Fixes)
- **`Cap312` (`1<<15`) Wire Efficiency, Multi-Path Striping & Brief Interactive Stripes**: Implemented `tsubasa v312.25` compact wire formats natively across Swift (`packages/TsubasaCore`), Kotlin (`android/tsubasa-core`), and Rust (`windows/crates/tsubasa-core`):
  - 8-byte `ShortHeader` (24 B AEAD overhead with 24-bit `nearest()` reconstruction), zero-overhead plain / 5 B TLS `obfs.Short` (automatically withholding `Cap312` when legacy `obfs=quic`/`dtls` is active so `v312.25` servers fall back seamlessly), `DataShaper.Short()` / `RecordShaper.Short()`, and short tunnel frames (`0x13`–`0x16` with SplitMix64 FEC seed).
  - Fake-TCP `Cap312` `PSH`-elision on interior TLS-record segments and receive-side TLS record uncoalescing.
  - Stream v312 frames (`0x10`–`0x1F`), multi-path `lane` stream striping with shared-bottleneck detection, dedicated **brief** interactive/datagram stripes (`briefSpan=8ms`) with `haste` post-idle burst pacing, passive length-drop detection (`PROBE` round 0), BBR `mood`/spell-loss resilience & `thirds`/`giveWay` fairness, hole-aware `kept()` window credit, `creditStep=32`, ordered `Stream.Cut()` RST draining, and `maxStreams` raised to `4096` on desktop (keeping Jetsam-safe mobile bridge caps).
- **`CapBack` (`1<<12`) QUIC Browser Lifecycle & 0-RTT Resume**: Added 29 s idle flow retirement (`27 s` keepalive while active, 24 h session retention), `0xd0` 0-RTT early-data resume behind fake `pre_shared_key` + `early_data` extensions, `fieldPath(Back=1)` / `fieldHere` reply handling, per-flow CIDs, and 15 min default session hop under `-look` (`0` disables).
- **Critical Protocol Fixes (`SynToken`, PR #26, PR #27, PR #30)**:
  - **Always-signed Fake-TCP `SynToken`**: Removed the `!lookEnabled` random ISN fallback in Swift (`SynToken.swift`) and Rust (`syntoken.rs`) so Fake-TCP clients with `-obfs` are never rejected as strangers by `v312.25` `-look-site` servers.
  - **Upstream PR #26 / #27 / #30**: Fixed stream connection-window leak on trailing data after local `Close` (PR #26), cleared stale BBR `qProbe` at `beginCycle` (PR #27), and handled Careful Resume `cr.sent == 0` retreat in `crJudge` (PR #30) across Swift, Kotlin, and Rust.

### Linux Server (`312.25-yamabiko`, Go `1.27.5`) & Installer
- Upgraded vendored `third_party/tsubasa/` and `scripts/install-node.sh` to upstream **`AFK-in-RL/tsubasa v312.25`** (`e70cc8c`, **Go `1.27.5`**), gaining **server auto-disguise** (serving plain, `-obfs`, `-look quic`, and Fake-TCP TLS clients simultaneously on one port with dynamic SNI mirroring), Linux Fake-TCP TSO (`AF_PACKET`/`PACKET_VNET_HDR`) + `sendmmsg` batching + `nf_conntrack` `BE_LIBERAL` + IPv6/multi-path Fake-TCP, automatic cgroup/RAM `GOMEMLIMIT=75%` memory shedding, and systemd `CAP_NET_BIND_SERVICE` + `ExecReload=/bin/kill -HUP $MAINPID`.
- **Preserved Triple-Stack TCP/TLS Overlay**: Vanilla upstream `v312.25` removed TCP/TLS stream transport (`-tcp-listen`); Yamabiko carries forward a clean `streamconn` + `relay/stream.go` + `relay/masquerade.go` (`RunTripleTunServer`) overlay wired into `v312.25`'s shared `tunHub` and `ListenWire("auto")` so sandboxed iOS (`NEPacketTunnelProvider`) and non-root Android (`VpnService`) retain UDP-blocked TCP/TLS fallback alongside bounded HTTP masquerade.
- Fixed `scripts/install-node.sh` so `--upgrade` honors explicit CLI flag overrides (`--look`, `--look-site`, `--faketcp-port`, `--tcp-port`) and `--binary /usr/local/bin/tsubasa-tun` skips redundant same-file `install` copies.

### Cross-Platform Client Upgrades (iOS, macOS, Android, Windows)
- **`fec.min = 0` Default**: Changed default `fecMin` from `1` to `0` across all four platforms and removed Swift/Kotlin `<= 0 -> 1` clamps, eliminating wasted repair bytes on 0%-loss links.
- **Active HTTP/3 Refusal (`noHTTP3`)**: Ported stateless RFC 9000 QUIC Version Negotiation (`0x1a2a3a4a`) responder on outbound UDP:443 QUIC Initials across all four TUN dataplanes when streams are enabled (catching cached `Alt-Svc: h3`, DoH browsers, and Global Mode), with an optional **"Allow HTTP/3"** toggle in Settings.
- **Layer-3 `linkOnly` Multicast & Broadcast Filter**: Dropped outbound IPv4 multicast (`224.0.0.0/4`) and TUN subnet broadcast packets at Layer 3 in all four TUN loops to prevent idle chatter and improve mobile battery life.
- **`tsubasa://` `ip=.0/24` Subnet Auto-Pick & `also=` Multi-Address**: Auto-pick a valid host IP when `-multi -link` emits a masked network CIDR (`ip=10.9.0.0/24`), and parse/preserve comma-separated `also=` extra server addresses (`CarryFew=0x40`) across all four clients.
- **Nodes Batch UDP RTT Probe**: Added one-click non-root-safe UDP reachability probing and RTT badges in Nodes UI across all four clients (never loading WinDivert or arming PF for probes; marking unanswered Fake-TCP nodes cleanly rather than dead).
- **Hidden-Window Telemetry Polling Pause**: Paused 1 Hz status/telemetry polling when windows are closed, minimized to tray, or backgrounded on macOS, Windows, and Android (matching iOS background suspension).

### Platform-Specific Improvements & CI
- **iOS (TrollStore Unsigned IPA IPC Entitlements & Disconnect Reporting)**:
  - Fixed `.github/workflows/build-ios.yml` and `.github/workflows/release.yml` unsigned IPA ad-hoc signing to stamp `application-identifier` (`TROLLTROLL.<bundleId>` / `TROLLTROLL.<extBundleId>`) and `com.apple.developer.team-identifier` (`TROLLTROLL`) into temporary entitlements plists (verified via `codesign -d --entitlements - --xml`, while keeping committed `ios/{App,Extension}/*.entitlements` clean for App Store / Ad-Hoc builds) so TrollStore installations can establish `NETunnelProviderSession.sendProviderMessage` IPC between App and PacketTunnel Extension.
  - Added mid-session `.connected -> .disconnected` disconnect error surfacing, explicit `NEVPNConnectionError.pluginFailed` Jetsam OOM explanation, and an "extension silent / IPC unresponsive" diagnostic banner.
- **macOS (PF Anti-Flush Hardening & Fake-TCP Resilience)**:
  - Hardened XNU Fake-TCP with PF anchor anti-flush watchdog & post-TUN re-arm burst (protecting against third-party firewall/VPN tools flushing PF anchors), peer-RST `FakeTCPDisconnectGate` reconnect & watchdog, and `v312.25` `AutoWire` (`faketcp-auto`) sustained-download trial + TCP/TLS fallback.
- **Windows (Priority Boost, WinDivert Batching, IPv6 Fake-TCP, Memory Trim & Anti-Cheat Notice)**:
  - Raised `yamabiko-daemon` from `NORMAL_PRIORITY_CLASS` to `ABOVE_NORMAL_PRIORITY_CLASS` on startup (preserving custom priorities; slashing p90 TUN latency under CPU load).
  - Upgraded optional user-supplied WinDivert FFI loader (`faketcp_win.rs`, never bundled) to batched `WinDivertRecvEx` (up to 255 packets/call) + queue tuning + IPv6 Fake-TCP, added `SetProcessWorkingSetSizeEx(-1, -1)` working-set trim on tray hide and 15 s post-connect settle, upgraded `AutoWire` to `v312.25`, and added a kernel anti-cheat warning in the Windows node editor.
- **Versioning**: Bumped client releases to **`3.3.0`** (`3.3.0-swift`, `3.3.0-kotlin`, `3.3.0-rust`) and server baseline to **`312.25-yamabiko`**.

---

## [3.2.0] - 2026-12-24

### Post-Quantum Hybrid Handshake (`CapPQ` / FIPS 203 ML-KEM-768)
- Implemented clean-room FIPS 203 final **ML-KEM-768** + FIPS 202 **Keccak / SHA3 / SHAKE** natively across all four clients with **zero new external dependencies**:
  - **iOS 17+ & macOS 14+ (`packages/TsubasaCore`)**: Constant-time C99 implementation in `CTsubasaGF/{keccak.c,mlkem768.c,include/CTsubasaPQ.h}` with Swift wrapper `MLKEM768.swift` and `memset_s` secret zeroization.
  - **Android (`android/tsubasa-core`)**: Pure Kotlin/JVM implementation (`Keccak.kt`, `MLKEM768.kt`), zero NDK/CGO and zero new Gradle dependencies.
  - **Windows (`windows/crates/tsubasa-core`)**: Pure Rust implementation (`crypto/{keccak.rs,mlkem768.rs}`), heap-boxed for Windows 1 MiB stack safety and volatile-zeroized on `Drop`, zero new Cargo crates.
- Verified byte-exact against Go `1.27.4` FIPS 140-3 CAST vectors (including `ByteDecode_12` `< 3329` modulus rejection and constant-time implicit reject).
- Added full **`CapPQ` (`1<<7`)** dual-phase AEAD upgrade support across all four clients: both two-step **`TypeKEM (0x0E)`** FEC-coded upgrades on `-obfs` UDP / lossless `14+13+confirm` TCP-TLS links and **1-RTT `HybridInitiator`** ML-KEM-768 + X25519 hybrid handshakes under `-look quic` / `-look tls`, with automatic phase-0 classical fallback when `CapPQ` is disabled (`Config.DisablePQ` / `pq=0`).

### Chrome 158 Browser Mimicry (`-look quic` & `-look tls`)
- Implemented native Chrome 158 QUIC v1 & TLS 1.3 mimicry across all four clients (`packages/TsubasaCore/Sources/TsubasaCore/Mimic/`, `android/tsubasa-core/.../mimic/`, `windows/crates/tsubasa-core/src/mimic/`) and `scripts/install-node.sh` (`--look quic --look-site www.cloudflare.com:443`).
- Embedded exact Chrome 158 `X25519MLKEM768`/ECH ClientHello templates (`quic_clienthello_158.hex` 1,913 B and `tls_clienthello_158.hex` 1,912 B), RFC 9001 QUIC v1 Initial protection, coalesced RX & loss recovery (`Resend`, 64 B `helloTail` recovery, `FlightRepeat`), asymmetric 9 B C→S / 1 B S→C `MimicDataShaper` (AES-128-ECB), and parallel `PathJoin` across extra UDP paths and port hops.
- Added REALITY-style raw TCP Chrome TLS 1.3 mimicry (`-look tls` / `-tcp-listen` under `-look quic`) with AES-256-CTR record framing requiring **zero local VPS TLS certificates** (unauthenticated probes are forwarded to `--look-site`, default `www.cloudflare.com:443`).

### Fake-TCP Transport (Linux Server & Desktop Clients)
- **Linux Server (`third_party/tsubasa/` & `scripts/install-node.sh`)**: Added triple-stack **`-faketcp-listen`** (`RunTripleTunServer` serving UDP + TCP/TLS + Fake-TCP simultaneously over a single shared `tunHub`, preserving `synGate` + gVisor `sitestack` active-probe forwarding under `-look quic`, plus distinct-port `RunDualUDPFakeTCPServer`) and `scripts/install-node.sh --faketcp-port <port|first-last>` (strictly validated `<= 64` ports, non-overlapping with `--port`/`--tcp-port`, firewall rules, dual share links, and `--upgrade` support).
- **Portable Fake-TCP Core**: Implemented IPv4+TCP framing/checksums, Windows-desktop stack look, RFC 5961 RST resistance, `SynToken`/`SynGate` (±2 m skew + cross-IP protection), `TLSSegments` (1,400 B segments + 5 B `RecordShaper`), and `AutoWire` (`faketcp-auto`) in Swift (`TsubasaCore/FakeTCP/`) and Rust (`tsubasa-core/src/faketcp/`).
- **macOS Root TUN Daemon (`YamabikoDaemon/FakeTCPTransport.swift`)**: Added XNU privileged backend strictly gated on `geteuid() == 0` (`SOCK_RAW` + `IP_HDRINCL` TX, kernel-filtered `/dev/bpf*` + `BIOCSETF` RX, and ref-counted `pfctl -E`/`-X` anchor RST drop that never flushes the main `pf` ruleset and cleans up on disconnect/`SIGINT`/`SIGTERM`).
- **Windows Admin Service (`yamabiko-daemon/src/faketcp_win.rs` & `service_win.rs`)**: Added dynamic `LoadLibraryExW` FFI loader for optional user-supplied official WHQL-signed **WinDivert 2.2+** (`WinDivert.dll` + `WinDivert64.sys`) staged alongside `yamabiko-daemon.exe` inside Admin-only `%ProgramFiles%\Yamabiko\Service\` (symlink/reparse rejected, zero `PATH` fallback; **never bundled** in PolyForm releases due to LGPLv3/GPLv2 licensing).
- **Graceful Fallback**: Non-root macOS Proxy Mode, non-elevated/WinDivert-absent Windows, sandboxed iOS (`NEPacketTunnelProvider`), and non-root Android (`VpnService`) gracefully fall back to UDP / TCP-TLS while retaining full Chrome 158 `-look quic` / `-look tls` + `CapPQ` support.

### Wire v2 Parity, `tsubasa://` URIs, Interop & Release Versioning
- Wired **`SayAddrs`** (`FieldAddrs4`/`FieldAddrs6`) on connect and seamless make-before-break **`SayInPlaceOf`** (`FieldPlace`) on re-handshake across Swift, Kotlin, and Rust.
- Updated `tsubasa://` URI import/export and all four native client UIs to support upstream `-link` parameters (`look=quic|tls`, `sni=`/`look_name=`, `ip=` alias for `tun=`, `faketcp=`, `pq=`, `transport=faketcp|faketcp-auto`), while preserving full backward compatibility with `obfs=quic|dtls|tls|none`.
- Expanded `third_party/tsubasa/tools/interopserver/` with 5 live v3.2.0 test endpoints (`no_pq_port`, `look_quic_port`, `look_quic_lossy_port`, `look_quic_v1_reject_port`, `look_tls_port`) verified across Swift, Kotlin, and Rust live interop suites.
- Bumped client versions to **`3.2.0`** (build **`34`** on iOS/macOS/Android) and native engine versions to `3.2.0-swift`, `3.2.0-kotlin`, and `3.2.0-rust`.

---

## [3.1.1] - 2026-12-24

### Public Release (`theslugger/yamabiko-slugger`), Unsigned iOS IPA & Quick Start Docs
- Published the repository under **`theslugger/yamabiko-slugger`** (`https://github.com/theslugger/yamabiko-slugger`) and bumped client release versions across iOS, macOS, Android, and Windows to **`3.1.1`**.
- Added **`Yamabiko-iOS-v3.1.1-unsigned.ipa`** to `.github/workflows/release.yml` (and updated `.github/workflows/build-ios.yml`) with bundled PolyForm `LICENSE`, `NOTICE`, and `THIRD_PARTY_NOTICES.md`, plus ad-hoc-embedded `Network Extensions (packet-tunnel-provider)` entitlements for direct TrollStore installation and clean re-signing with paid Apple Developer certificates (Feather / ESign / Sideloadly / Xcode).
- Made iOS bundle/extension runtime identifiers (`VPNManager.swift` & `PacketTunnelProvider.swift`) derive dynamically from `Bundle.main.bundleIdentifier` with zero hardcoded App Group dependency so self-signing across arbitrary `<your.bundle.id>` + `<your.bundle.id>.tunnel` (with or without `group.<your.bundle.id>`) works out-of-the-box without recompiling.
- Added prominent bilingual **"Quick Start: Deploy & Connect in 3 Minutes"** / **"快速开始：3 分钟自建部署与使用"** sections to `README.md` and `README.zh-CN.md`, and direct `curl` installer download commands to `docs/server-setup.md` and `docs/server-setup-guide.md`.

### Legal, Attribution & Community Health
- Added root [LICENSE](LICENSE) (**PolyForm Noncommercial License 1.0.0**, verbatim copy of `third_party/tsubasa/LICENSE`), [NOTICE](NOTICE) preserving verbatim `Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)` and transparently attributing reused `AFK-in-RL/yamabiko` icon assets alongside the unofficial-client non-endorsement disclaimer, and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) (covering `AFK-in-RL/tsubasa`, `AFK-in-RL/yamabiko`, WireGuard LLC Wintun Prebuilt Binaries License, `gaoyifan/china-operator-ip` MIT, Rust crates, Go modules, and Android dependencies).
- Added [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) (Contributor Covenant 2.1), [CHANGELOG.md](CHANGELOG.md), and GitHub issue/PR templates.
- Bundled `LICENSE`, `NOTICE`, and `THIRD_PARTY_NOTICES.md` (plus Wintun `LICENSE.txt` on Windows) into macOS `.app`/`.dmg`, Windows Portable ZIP & Inno Setup installer, Android APK assets, and `/usr/local/share/doc/tsubasa/` on Linux servers, and added in-app License & Attribution sections across all four client UIs.
- Added `SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0` headers across native core libraries, `third_party/tsubasa/tools/interopserver/`, and `scripts/`.

### GeoIP Dataset Migration (`MIT License`)
- Migrated `scripts/update-rules.py`, embedded `SplitRuleData.{swift,kt,rs}`, and runtime Rule Mode updaters across Apple, Android, and Windows from `Loyalsoldier/geoip` (`CC-BY-SA-4.0`) to **`gaoyifan/china-operator-ip`** (`MIT License`, `ip-lists/china.txt`: 4,111 collapsed IPv4 CIDRs covering 285,107,711 IPv4 addresses; mobile bypass coverage `98.16%` on iOS `<= /18`, `98.89%` on Android 13+ `<= /19`, `97.19%` on Android 8–12 `<= /17`).
- Added prefix security guards rejecting prefixes `< /8`, default routes, and RFC 1918 / loopback / link-local / CGNAT / multicast ranges in both `scripts/update-rules.py` and client runtime auto-updaters.

### Server & Node Installer (`310.34-yamabiko`)
- Upgraded vendored `third_party/tsubasa/` and `scripts/install-node.sh` from `310.29-yamabiko` to **`310.34-yamabiko`** (wire-compatible Wire Protocol v2).
- Hardened `relay/masquerade.go` with bounded reverse-proxy concurrency semaphore and read/write deadlines.
- Hardened `scripts/install-node.sh`: pinned upstream `v310.34` commit SHA, Go tarball SHA-256 verification against `go.dev/dl/?mode=json`, `GOTOOLCHAIN=local`, strict CLI input validation, `mktemp -d` (`0700`) temp handling, `umask 077` secret file creation, UFW `tsub0` route allow rules, and full `--uninstall` zram/swap cleanup.

### Security Hardening (Desktop, Mobile & Repo Hygiene)
- **macOS & Windows Control API (`127.0.0.1:19301`)**: Required 256-bit cryptographically random `Authorization: Bearer` tokens stored in restricted files, strict `Host` validation, rejection of `Origin`/`Sec-Fetch-Site` headers (blocking browser CSRF & DNS rebinding), bounded HTTP body parsing (fixing negative `Content-Length` crash on macOS), and strict validation of `tunAddr`/`dns`/`server` inputs.
- **Windows Service & Driver Security**: Eliminated `cmd.exe /C` service installation injection and user-writable SYSTEM binary LPE by installing `YamabikoService` under Admin-only `%ProgramFiles%\Yamabiko\Service\` via Win32 SCM APIs, verifying `wintun.dll` SHA-256 without PATH fallback, resolving explicit `%SystemRoot%\System32\netsh.exe`, and switching Inno Setup to `PrivilegesRequired=admin`.
- **macOS Helper & Storage**: Added SHA-256 verification before privileged helper installation, graceful `launchctl bootout`, `0600` permissions on `config.json`, secret redaction in `CustomDebugStringConvertible`, and `.private` unified log redaction.
- **Android**: Added interactive Material 3 confirmation dialog before importing/activating `tsubasa://` deep links, validated `packageName` regex in `RootHelper`, redacted secrets in `NodeConfig`/`TsubasaConfig` `toString()`, and enabled fail-closed CI release signing.
- **Repo Hygiene**: Expanded `.gitignore` with certificate/key/binary/IDE/Xcode/environment patterns (`*.pem`, `*.p8`, `*.pfx`, `*.crt`, `*.ipa`, `*.dmg`, `*.exe`, `*.msi`, `*.dll`, `*.xcarchive`, `*.dSYM`, `*.xcuserstate`, `xcuserdata/`, `DerivedData/`, `.swiftpm/`, `.env`, `.env.*`, `*.log`, `Local.xcconfig`, `.vscode/`, `.idea/`, `Thumbs.db`).

### Cross-Platform Routing, DNS Privacy & Parity
- Added a canonical 61-domain overseas proxy fast-path and optional **Strict Privacy DNS** mode across Apple, Android, and Windows so common overseas domains bypass plaintext domestic DNS queries with zero probe latency.
- Unified `AAAA` (28) / `SVCB` (64) / `HTTPS` (65) suppression and truncated (`TC=1`) UDP DNS cache skipping across all three native engines.
- Fixed Windows `tsubasa://` URI parity (`hop=off|none`, `tun=`, blocking `&insecure=1` override when `sni=` is set), WinTun RFC 1918 / link-local / CGNAT bypass routes, 60 ms remote DNS buffer timer + `extract_min_ttl`, live Rule↔Global `LocalTCPBridge` DNS sync, and intermittent Rust ↔ Go interop EOF race.
- Fixed Android blocking `InetAddress.getByName` in `YamabikoVpnService` and API <33 Global Mode LAN excludes.

### CI & Documentation
- Added public-safe GitHub-hosted `.github/workflows/ci.yml` covering Go, Apple Swift, Android Kotlin, Windows Rust, script linting, and license/notice compliance checks.
- Hardened build/release/rule-update workflows (GitHub-hosted defaults, minimal `permissions`, dynamic versioning, PR-based rule updates, dynamic `CHANGELOG.md` release notes).
- Rewrote bilingual `README.md` / `README.zh-CN.md` and `docs/server-setup-guide.md` / `docs/server-setup.md` for `v3.1.0` / Wire Protocol v2 / `310.34-yamabiko`.

---

## [3.1.0] — 2026-12-23

> **Breaking Change — Wire Protocol v2**: All `v3.1.0` clients require **Wire Protocol v2** (`min=2, max=2`) and refuse connections to older Wire v1 (`v3.0.x` / `v2.x` / `v1.0.0-rc.*`) servers. Existing nodes must be upgraded with `scripts/install-node.sh --upgrade --allow-protocol-upgrade`.

### Added
- Upgraded full stack (Apple Swift, Android Kotlin, Windows Rust, vendored `third_party/tsubasa`, and `scripts/install-node.sh`) to **`tsubasa v310.29` (Wire Protocol v2)**.
- Stabilized steady stream path selection under multi-path load and added Careful Resume transfer-rate stabilization on the server.
- Tuned low-memory VPS (`<= 600 MiB` RAM) setup in `scripts/install-node.sh` with capped LZ4 zram (`128M` / `96M` `mem_limit`) and `GOMEMLIMIT=140MiB GOGC=50`.
- Added `PYTHONUTF8=1` handling for `install-node.sh --status` on non-UTF-8 VPS locales.

---

## [3.0.1] — 2026-12-20

### Changed
- Aligned full stack strictly to upstream `tsubasa 1.0.0-rc.3` rebuilt (`a17fa40`), including `v300.04`–`v301.01` `stripeCount` reap fixes, zero-allocation frame parsing, zero-copy FEC encoding, and XCTest alignment.

---

## [3.0.0] — 2026-12-20

### Added
- Upgraded full stack to `tsubasa 1.0.0-rc.3` **stripe-streams** with 4-path sharding across Swift, Kotlin, and Rust.
- Added C ARM64 NEON / EOR3 SIMD GF(256) acceleration kernel (`packages/TsubasaCore/Sources/CTsubasaGF/gf256_neon.c`) for Apple Silicon / iOS.
- Fixed Windows stripe unit test timer granularity and stamped `3.0.0` in Windows Inno Setup packaging.

---

## [2.2.8] — 2026-12-19

### Performance & Fixes
- Restored 110+ Mbps sustained throughput via 4-path sharded Streams, `utun` batch caps, TCP SACK/Timestamps in `LocalTCPBridge`, and high-loss UDP fallback fixes.
- Fixed Swift `StreamBBR` spurious-loss rollback scaling by fold bucket.

---

## [2.2.7] — 2026-12-18

### Performance
- Boosted UDP + Streams throughput to 120+ Mbps via BBRv3 fast ramp, BDP fate folding, and iOS bridge packet batching.

---

## [2.2.6] — 2026-12-18

### Fixed
- Resolved TCP/TLS speedtest disconnects, iOS NetworkExtension Jetsam memory leak, and BBR 5G cellular stall conditions.

---

## [2.2.5] — 2026-12-18

### Changed
- Upgraded full stack (Apple, Android, Windows, and vendored server) to `tsubasa v1.0.0-rc.2.5`.

---

## [2.2.0] — 2026-12-17

### Added
- Upgraded full stack to `tsubasa v1.0.0-rc.2.1` **Streams** (BBR + Tail-FEC), `LocalTCPBridge`, SplitMix64 FEC, and full-stack idle quiescence / 0 Hz adaptive timers for mobile battery life.
- Added one-click Linux server deployment script (`scripts/install-node.sh`) and initial server setup documentation.
- Added instant ICMPv6 unreachable handling (`Refuser6`) on IPv4-only tunnels and fixed `10.0.0.0/8` overlap and `StreamConn` deadlocks.

---

## [2.1.1] & [2.1.0] — 2026-12-15

### Added
- Added **Rule Mode** split routing across all clients with automated weekly rule updates, seamless handoff, and one-tap node switching.
- Added automated macOS system proxy management in Proxy Mode, `.dmg` packaging, and unified GitHub Actions release workflow.
- Added Windows native desktop client (**Rust + GPUI + `yamabiko-daemon` + WinTun**).

---

## [2.0.0] — 2026-12-15

### Added
- Rebuilt iOS and macOS around the native Swift `TsubasaCore` engine and shared `YamabikoShared` UI package (replacing the initial `v1.0.5`–`v1.0.6` iOS MyGo prototype).
- Added native Kotlin `tsubasa-core` + Jetpack Compose Material 3 Android client.
- Added multi-path cellular failover, `SHAPECFG` + Calibrator tuning, O(1) path estimator rings, and high-throughput packet batching.
