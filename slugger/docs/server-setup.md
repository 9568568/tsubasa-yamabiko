# Yamabiko / Tsubasa Self-Hosted Server Setup Guide

> [中文版 (docs/server-setup-guide.md)](server-setup-guide.md) · [Back to README](../README.md)
>
> **Target audience**: Operators running **Yamabiko `v3.5.8`** (unofficial native iOS / macOS / Android / Windows clients) who want to deploy a self-hosted Linux VPS running **`tsubasa-tun` `314.03-yamabiko` (Wire Protocol v2)** — unified single script supporting one-click full-featured defaults (QUIC-first links + UDP port-hop + TCP `:15300` auto-detect + auto Fake-TCP + `--host` domain links + `-firewall`), an interactive menu (`yamabiko-node`), and headless Agent `--yes`/`--apply`/`--json` automation.
>
> **Upstream Attribution & Noncommercial License Notice**: The server binary is built from [AFK-in-RL/tsubasa](https://github.com/AFK-in-RL/tsubasa) (`v314.03`, commit `9d26211`) and is governed by the **PolyForm Noncommercial License 1.0.0** (source-available, **not** an OSI-approved open-source license; commercial use requires a separate license from `AFK-in-RL`). This repository is an independent, unofficial client project and is not affiliated with or endorsed by `AFK-in-RL`. During installation, `scripts/install-node.sh` installs the upstream `LICENSE` and `NOTICE` files to `/usr/local/share/doc/tsubasa/{LICENSE,NOTICE}`.

---

## Protocol Baseline: Wire Protocol v2 (`314.03-yamabiko`)

> [!IMPORTANT]
> **All Yamabiko Wire v2 clients strictly enforce Wire Protocol v2 (`min=2, max=2`) and refuse connections to legacy Wire Protocol v1 servers (`v1.0.0-rc.*`, `1.2.x`, `30x`).**
>
> - **Fresh installs**: Running `install-node.sh` (or `yamabiko-node`) deploys **`314.03-yamabiko`** (Wire Protocol v2) directly and exports **`look=quic&hello=browser`** links by default.
> - **Upgrading an existing `>=313.05` Wire v2 server**: Run `sudo yamabiko-node --upgrade` — when flags and unit settings are unchanged, the script automatically performs a **~0.2 s zero-downtime `systemctl reload`** (`anew` + `Hold()`/`GoOn()`) without dropping active sessions.
> - **Upgrading an existing Wire v1 server**: `--upgrade` includes a built-in safety guardrail that aborts cross-generation `v1 -> v2` upgrades so legacy clients are not disconnected unexpectedly. Once your clients are updated, opt in explicitly:
>   ```bash
>   sudo ./yamabiko-node-install.sh --upgrade --allow-protocol-upgrade
>   ```

### What `314.03-yamabiko` Enables
- **Upstream `AFK-in-RL/tsubasa v314.03` Wire v2 engine**: `ports=` multi-port failover & listener support, cloud metadata SSRF protection (`hostsOwn`), `lastNumber = 2^62 - 1` packet-number hardening, `PR #90–#98` stream/FEC fixes, `CapCredit` (bit 28) proactive in-session QUIC look flow renewal (`-renew-flows`) with `atPort` + `odd` guard band, `CapElsewhere` 29-site Akamai SNI rotation & comma-separated custom `look-name`, 3-bucket `trialGate` DoS protection, 64-entry chunked `RecvStore`, `PR #83/#89` idle-stream scan skip & bounded 1-RTT `lull` stall recovery, `PR #76–#81` Along FEC/PMTU fixes, 1-RTT Post-Quantum **`CapPQ` (FIPS 203 ML-KEM-768 + X25519 `InPieces`)**, continuous sliding-window **`CapAlong` streaming UDP FEC**, compact **`Cap312`** multi-path stream striping + `brief` interactive stripes, 24-hour **`CapWaits` + `KeepOver`** session retention, **`CapBack`** 0-RTT resume, BBR `back`/`unheard` upload-download separation, active PMTU probing (`CapProbed`), and Linux `recvmmsg`/`sendmmsg` + UDP GSO batching.
- **Simultaneous Multi-Disguise Auto-Detection on `:15300` (`--look auto`, default)**:
  - **UDP (`15000-15999 -> :15300`)**: Simultaneously serves Chrome 159 `look=quic`, legacy `-obfs` (`quic`/`dtls`/`tls`/`none`), and plain Wire v2 clients on a single port, dynamically mirroring SNIs.
  - **TCP (`:15300`, preserved triple-stack mobile fallback)**: A single raw TCP listener inspects the first TLS record (`StreamTLS` + `AcceptTLS`) and seamlessly routes **Chrome 159 `look=tls`** (zero-cert REALITY-style mimicry), **standard `TCP/TLS`** (`CapPQ` / `obfs=tls` / CA-verified or self-signed TLS), and **unauthenticated active HTTPS probes** (bounded HTTP masquerade) simultaneously — keeping sandboxed iOS (`NEPacketTunnelProvider`) and non-root Android (`VpnService`) connected even when UDP is blocked.
- **Non-Cloudflare Default Cover SNI (`www.fastly.com`)**: Defaults to **`www.fastly.com`** (`--sni www.fastly.com` / `--look-site www.fastly.com:443`, self-signed cert CN `www.fastly.com`) — verified live for HTTP/2 + HTTP/3 (`alt-svc: h3=":443"`), TLS 1.3 & QUIC `X25519MLKEM768` (`0x11ec`), clean China DNS resolution, and zero Cloudflare dependency.
- **Optional Kernel Fake-TCP (`--faketcp-port`)**: Runs UDP + TCP/TLS + kernel Fake-TCP (`TCP_REPAIR` takeover) simultaneously over one shared `tsub0` TUN device (`RunTripleTunServerWith`).
- **Native Private Mesh (`--mesh`, `--mesh-new`, `--mesh-join`, `--out`)**: Joins your Linux VPS directly into the same decentralized `*.internal` Mesh as Yamabiko's `Machines` UI (Ed25519 certs, CRDT state, read-only DHT discovery, strict 1-hop blind relay, remote management with 60 s `tryAfar` rollback).
- **`nftables` Flood Shield & Dual-Stack Port Hopping (`--firewall`, default on)**: Enables `tsubasa-tun`'s built-in `-firewall` (flood protection, OpenNAT, flowtable acceleration) alongside persistent `inet tsubasa_hop` (`nat prerouting priority -92` + `filter prerouting -150` `stranger` rate-limit).
- **0.2 s Live Reload & Local Unix Control Socket**: `ExecReload=/bin/kill -HUP $MAINPID` for seamless upgrades, `-control unix:/run/tsubasa/control.sock` (`/v1/users` and `/v1/flows` surfaced via `--status`), and automatic low-RAM safeguards (`<= 600 MiB`: `-conn-window 16M`, `GOMEMLIMIT=140MiB`, `GOGC=50`, capped `128 MiB` LZ4 `zram` + low-priority `1 GiB` `/swapfile`).

---

## 1. Prerequisites

1. **A Linux VPS**
   - Supported distros: Debian 12/13, Ubuntu 22.04/24.04, Rocky / AlmaLinux 9 (`amd64` or `arm64`, with `systemd` and `/dev/net/tun`).
   - Resources: 1 vCPU and 512 MiB–1 GiB RAM is sufficient.
   - Cloud security group / external firewall ports to allow:
     - **UDP `15000-15999`** (port-hopping range; if using `--no-hop`, open only the primary UDP port `15300`)
     - **TCP `15300`** (simultaneous `look=tls` + `TCP/TLS` + HTTPS masquerade listener; defaults to the same port as UDP)
     - **TCP `15301`** (optional — only when enabling Fake-TCP via `--faketcp-port 15301` or a custom port/range up to 64 ports, distinct from `--port`/`--tcp-port`)
     - **TCP `80`** (only temporarily needed when issuing a Let's Encrypt certificate via `--domain`)
2. **Choosing a Disguise / TLS Mode**
   - **Auto-Detect Triple-Stack (`--look auto`, default — recommended)**: Simultaneously accepts `look=quic`, `look=tls`, `obfs=tls`, plain UDP, standard `TCP/TLS`, and HTTPS masquerade on `:15300`, using cover SNI **`www.fastly.com`** (override via `--sni <domain>` or `--look-site <host:port>`). Generates a self-signed ECDSA P-256 certificate (`/etc/tsubasa/tls/server.{crt,key}`, CN `www.fastly.com`) unless `--domain` or `--cert`/`--key` is supplied.
   - **Pure Zero-Cert Chrome 159 Mimicry (`--look quic --sni www.fastly.com`)**: Requires **no domain and no local TLS certificate** (skips cert generation and omits `-tcp-cert`/`-tcp-key`/`-tcp-masquerade`). Both UDP (`look=quic`) and TCP (`look=tls`) authenticate peers cryptographically inside Chrome 159 ClientHello frames while splicing unauthenticated probes directly to `--look-site` (`www.fastly.com:443`).
   - **CA-Verified Traditional TLS (`--domain <YOUR_DOMAIN>` or `--cert`/`--key`)**: Uses a CA-trusted Let's Encrypt or custom certificate while retaining `:15300` simultaneous `look=tls` + strict CA-verified `TCP/TLS` + bounded HTTPS masquerade. Renewed certificates hot-reload automatically.

---

## 2. One-Command Deployment (Unified 3-Mode Script, Recommended)

Run the single consolidated [scripts/install-node.sh](../scripts/install-node.sh) on your VPS (auto-registers `yamabiko-node`):

```bash
# 1. One-click full-featured default install (UDP + hop + TCP/TLS auto-detect + auto Fake-TCP + www.fastly.com + firewall)
curl -fsSL https://raw.githubusercontent.com/theslugger/yamabiko-slugger/main/scripts/install-node.sh | sudo bash

# 2. Interactive management menu (install, 2s Fake-TCP toggle, SNI/look, Mesh, links, 0.2s reload, uninstall)
curl -fsSL https://raw.githubusercontent.com/theslugger/yamabiko-slugger/main/scripts/install-node.sh -o yamabiko-node.sh && chmod +x yamabiko-node.sh && sudo ./yamabiko-node.sh

# 3. Agent / automation headless CLI (--yes zero prompts, --json pure stdout JSON, --apply 2s config change without Go rebuild)
sudo yamabiko-node --yes --json
sudo yamabiko-node --apply --faketcp-port 443 --sni www.fastly.com --json
```

### Common Deployment Variations

```bash
# 1. Zero-cert Chrome 159 QUIC/TLS 1.3 mimicry (default SNI: www.fastly.com)
sudo ./yamabiko-node-install.sh --look quic --sni www.fastly.com --name Tokyo-Node

# 2. Triple-stack + Native Mesh (UDP + TCP auto-detect + Fake-TCP + Mesh + Flood Shield)
sudo ./yamabiko-node-install.sh \
  --look auto \
  --sni www.fastly.com \
  --faketcp-port 15301 \
  --mesh /etc/tsubasa/mesh \
  --mesh-new \
  --name Tokyo-Mesh

# 3. Join an existing Mesh network (pass invite via env var to keep it out of `ps`)
TSUBASA_MESH_JOIN='tsubasa-join:...' sudo -E ./yamabiko-node-install.sh \
  --mesh /etc/tsubasa/mesh \
  --name Edge-Node

# 4. CA-verified TLS with Let's Encrypt (strict outer SNI verification + HTTPS masquerade)
sudo ./yamabiko-node-install.sh --domain vpn.example.com --name Tokyo-TLS

# 5. Custom port, hop range, existing cert, and Fake-TCP
sudo ./yamabiko-node-install.sh \
  --cert /path/to/fullchain.pem \
  --key /path/to/privkey.pem \
  --port 25300 \
  --hop 25000-25999 \
  --faketcp-port 25301 \
  --masquerade https://example.org/ \
  --name Custom-Node

# 6. Disable UDP port hopping (single UDP/TCP port only)
sudo ./yamabiko-node-install.sh --no-hop --port 15300
```

### Complete Installer Flags Reference

| Flag | Default | Description |
|---|---|---|
| `--host <domain\|ip\|auto>` | `auto` | Hostname or IP emitted in `tsubasa://` share links (`--domain` is used automatically when set; pass `auto` to fall back to public IP). |
| `--sni <domain>` | `www.fastly.com` | Cover SNI domain (sets `--look-site <domain>:443` and default self-signed cert CN). Verified non-Cloudflare Fastly default supporting TLS 1.3 + HTTP/3 `X25519MLKEM768`. |
| `--look <auto\|quic\|none>` | `auto` | `auto` enables simultaneous `look=tls` + standard `TCP/TLS` + HTTPS masquerade on `:15300` alongside UDP auto-disguise; `quic` skips local certs and splices probes to `--look-site`. |
| `--look-site <host:port>` | `www.fastly.com:443` | Explicit active-probe target (`domain:port` allowlist; IP literals and shell metacharacters rejected). |
| `--port <port>` / `--tcp-port <port>` | `15300` | Primary UDP and TCP listener ports (`--tcp-port` defaults to `--port`). |
| `--faketcp-port <port\|range\|none>` | off | Optional kernel Fake-TCP port or continuous range (≤64 ports, non-overlapping with `--port`/`--tcp-port`). Pass `none` on `--upgrade` to disable. |
| `--hop <first-last>` / `--no-hop` | `15000-15999` | Dual-stack `nftables` UDP port-hopping range (`inet tsubasa_hop` priority `-92` + `stranger` rate-limit). |
| `--firewall` / `--no-firewall` | enabled | Toggles `tsubasa-tun`'s built-in `nftables` flood shield, OpenNAT, and flowtable rules. |
| `--mesh <dir\|none>` | off | Directory for native Mesh keys/state (e.g. `/etc/tsubasa/mesh`). Pair with `--mesh-new` (prints one-time `tsubasa-owner:` key) or `TSUBASA_MESH_JOIN=...` (`--mesh-join`). |
| `--out <target\|none>` | off | Optional Mesh internet exit for clients (`NAME` or `BY>NAME`; pass `none` to restore direct egress). |
| `--domain <fqdn>` / `--cert` + `--key` | self-signed | Issues a Let's Encrypt cert via Certbot standalone or reuses an existing PEM chain/key. |
| `--masquerade <url>` | `https://news.ycombinator.com/` | Bounded HTTP reverse-proxy target for non-tsubasa HTTPS probes under `--look auto`/`none` (pass `""` to disable). |
| `--psk <secret>` / `TSUBASA_PSK` | random 32-char | Custom shared secret (prefer `TSUBASA_PSK` env var so it never appears in `ps`); `--reset-psk` rotates on reinstall. |
| `--name <label>` / `--tun-addr <cidr>` | auto / `10.9.0.1/24` | Node display label in `#fragment` and server TUN subnet. |
| `--binary <path>` | source build | Installs a precompiled `tsubasa-tun` binary (skips Go build; supports in-place `/usr/local/bin/tsubasa-tun`). |

> **Built-in installer security hardening**:
> - Strict regex validation of CLI arguments (rejecting whitespace, newlines, shell metacharacters, and `..` path traversal).
> - Pinned upstream `AFK-in-RL/tsubasa` `v314.03` commit SHA (`9d26211`) verification, official Go tarball SHA-256 verification against `go.dev/dl/?mode=json`, and `GOTOOLCHAIN=local`.
> - `mktemp -d` (`0700`) temporary directories with `EXIT` cleanup; `umask 077` + `0700` `/etc/tsubasa` and `/etc/tsubasa/tls` before generating keys or writing `/etc/tsubasa/tun.env` (`0600`).
> - When **UFW** is active, opens UDP/TCP inbound ports **and** adds `ufw route allow in on tsub0 out on <WAN_IF>` (preventing silent blackholing when UFW's default `FORWARD` policy is `DROP`).
> - Installs `/usr/local/share/doc/tsubasa/LICENSE` and `/usr/local/share/doc/tsubasa/NOTICE`.

### Day-2 Maintenance Commands

```bash
sudo ./yamabiko-node-install.sh --status      # Service health, /v1/users & /v1/flows, nft flood/hop counters, Mesh peers, logs
sudo ./yamabiko-node-install.sh --show-link   # Reprint tsubasa:// share URI(s)
sudo yamabiko-node --upgrade                 # Lossless upgrade (0.2s systemctl reload when >=313.05 & flags unchanged)
sudo ./yamabiko-node-install.sh --upgrade --allow-protocol-upgrade  # Confirm Wire v1 -> Wire v2 upgrade
sudo ./yamabiko-node-install.sh --uninstall   # Clean removal of services, nft/UFW rules, config, and script-created zram/swap
```

---

## 3. Building from Source / Cross-Compiling (Advanced)

This repository vendors `314.03-yamabiko` under `third_party/tsubasa/` (requires **Go `1.27.5+`**; `install-node.sh` fetches `go1.27.5` automatically if absent).

### 3.1 Cross-Compile Locally & Install via `--binary`

```bash
git clone https://github.com/theslugger/yamabiko-slugger.git
cd yamabiko-slugger/third_party/tsubasa

go version   # Requires Go 1.27.5+
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOTOOLCHAIN=local \
  go build -trimpath -ldflags "-s -w" -o tsubasa-tun ./cmd/tsubasa-tun
```

Upload `tsubasa-tun` to your VPS and let `install-node.sh` configure sysctl, TLS, systemd, nftables, Mesh, and firewall rules without compiling on the VPS:

```bash
sudo ./yamabiko-node-install.sh --binary ./tsubasa-tun --sni www.fastly.com --name My-Node
```

### 3.2 Manual Configuration Summary

If configuring `systemd` and `nftables` manually:
1. Install `tsubasa-tun` to `/usr/local/bin/tsubasa-tun` (`0755`) and copy `third_party/tsubasa/{LICENSE,NOTICE}` to `/usr/local/share/doc/tsubasa/`.
2. Enable IPv4 forwarding, `fq`, `bbr`, and 64 MiB socket buffers in `/etc/sysctl.d/99-tsubasa.conf`.
3. Create `/etc/tsubasa` (`0700`) and `/etc/tsubasa/tun.env` (`0600`) with `TSUBASA_PASSWORD=<32-char-random-key>`.
4. Launch `tsubasa-tun` with either **simultaneous auto-detect + triple-stack Fake-TCP + Mesh**:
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
   or **zero-cert pure `-look quic` mode** (omit `-tcp-cert`, `-tcp-key`, `-tcp-masquerade`, and add `-look quic`):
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
   - When `-tcp-cert` is configured, `StreamServer` (`StreamTLS != nil`) inspects each incoming TCP `:15300` connection via `AcceptTLS` first (serving Chrome 159 `look=tls`) and transparently upgrades non-mimic TLS `ClientHello`s via `tls.Server` into standard `TCP/TLS` + bounded HTTPS masquerade.
   - Add `ExecReload=/bin/kill -HUP $MAINPID` in your systemd unit for 0.2 s zero-downtime binary reloads.
   - If UFW is active with default `DROP` forwarding, run `ufw route allow in on tsub0 out on <WAN_IF>`.
5. For dual-stack UDP port hopping with `stranger` rate-limiting, load `/etc/tsubasa/porthop.nft` (priority `-92`, positioned cleanly between OpenNAT `-95` and `nobodys` `-90`).

---

## 4. Verification & Control Socket Inspection

```bash
# 1. Confirm version and Wire Protocol v2
/usr/local/bin/tsubasa-tun -version

# 2. Full status report (service, /v1/users, /v1/flows, nftables flood/hop counters, Mesh peers, logs)
sudo ./yamabiko-node-install.sh --status

# 3. Verify TUN interface, listeners, gateway NAT table, and port-hop table
ip addr show dev tsub0
ss -ulnp | grep tsubasa-tun
ss -tlnp | grep tsubasa-tun
nft list table ip tsubasa_gw_10_9_0_0_24
nft list table inet tsubasa_hop

# 4. Query the local Unix control socket directly
curl --unix-socket /run/tsubasa/control.sock http://localhost/v1/users
curl --unix-socket /run/tsubasa/control.sock http://localhost/v1/flows

# 5. Confirm PolyForm LICENSE and NOTICE are installed
ls -l /usr/local/share/doc/tsubasa/
```

---

## 5. `tsubasa://` Share URI Reference

All four native clients (iOS, macOS, Android, Windows) share the same `tsubasa://` URI format (including upstream `-link` parameters):

```text
# 1. Recommended (v3.4.0): Chrome 159 QUIC/TLS 1.3 mimicry (default non-Cloudflare SNI)
tsubasa://<PSK>@<VPS_IP>:15300?look=quic&sni=www.fastly.com&hop=15000-15999#My-Node

# 2. Triple-stack (Chrome 159 mimicry + Fake-TCP port hint for desktop clients)
tsubasa://<PSK>@<VPS_IP>:15300?look=quic&sni=www.fastly.com&hop=15000-15999&faketcp=15301#My-Node

# 3. Dedicated Fake-TCP direct link (macOS Root TUN Daemon / Windows Admin Service + WinDivert)
tsubasa://<PSK>@<VPS_IP>:15301?transport=faketcp&look=quic&sni=www.fastly.com#My-Node-FakeTCP

# 4. Traditional CA-verified TLS with strict SNI validation
tsubasa://<PSK>@<VPS_IP>:15300?obfs=quic&hop=15000-15999&sni=<YOUR_DOMAIN>#My-Node

# 5. Default self-signed TLS mode (empty SNI; UDP + cert-agnostic TCP/TLS fallback)
tsubasa://<PSK>@<VPS_IP>:15300?obfs=quic&hop=15000-15999#My-Node

# 6. Multi-address server (`also=`) without port hopping
tsubasa://<PSK>@<VPS_IP_1>:15300?look=quic&sni=www.fastly.com&also=<VPS_IP_2>:15300&hop=off#My-Node
```

### Supported URI Fields (Export vs. Import Scope)

| Component / Query Param | Description | Emitted on Export | Parsed on Import |
|---|---|---|---|
| `<PSK>` (`user`) | Shared secret (Argon2id-derived to 32-byte PSK) | Yes | Yes |
| `<HOST>:<PORT>` | Server IP/domain and port (use `[ipv6]:port` for IPv6) | Yes | Yes |
| `also` | Comma-separated extra server endpoints for multi-path striping (`CarryFew`) | Yes (when set) | Yes |
| `look` | Chrome 159 browser mimicry: `quic` or `tls` (requires cover domain in `sni=`) | Yes (when set) | Yes |
| `obfs` | Legacy obfuscation prefix: `quic`, `dtls`, `tls`, or `none`/`off` (ignored when `look=` is set) | Yes (when `look` is empty and enabled) | Yes |
| `hop` | UDP port-hopping range (e.g. `15000-15999`); `off` or `none` disables hopping | Yes (when set) | Yes |
| `sni` (`look_name` alias) | Cover domain matching server `--sni` / `--look-site` when `look=` is set; otherwise outer TLS SNI enforcing strict CA + hostname verification (`insecure` never overrides `sni`) | Yes (when set) | Yes |
| `transport` | `auto` (default: UDP with automatic TCP/TLS fallback), `udp`, `tcp`, `faketcp`, or `faketcp-auto` | Only when not `auto` | Yes |
| `faketcp` | Optional Fake-TCP port on triple-stack servers (e.g. `15301`) | Yes (when set) | Yes |
| `pq` | Post-Quantum ML-KEM-768 (`CapPQ`): enabled by default (`1`); set `pq=0` to disable on non-mimic links | Only when `0` | Yes |
| `tun` / `ip` | Optional fixed client TUN CIDR (auto-picks a valid host IP when given a `.0/24` subnet from upstream `-multi -link`) | No (local setting; Android emits if non-empty) | Yes |
| `paths` | Concurrent UDP paths (`1`–`8`, default `4`) | No (local setting; Android emits if != 4) | Yes |
| `#<NAME>` (`fragment`) | Display name (Android deep links display an interactive confirmation dialog showing host, port, and SNI before importing) | Yes | Yes |

> **Fake-TCP client note**: Fake-TCP runs on **macOS Root TUN Daemon** (`SOCK_RAW` + `/dev/bpf*` + ref-counted `pf` anchor) and **Windows Admin Service** (requires user-supplied official WHQL-signed **WinDivert 2.2+** `WinDivert.dll` + `WinDivert64.sys` placed beside `yamabiko-daemon.exe` — never bundled due to LGPLv3/GPLv2 licensing, and *may trigger kernel game anti-cheat*). Sandboxed **iOS** and non-root **Android** automatically fall back to UDP (`look=quic`) / TCP (`look=tls` or `TCP/TLS`).

---

## 6. Troubleshooting

1. **Handshake failure or protocol mismatch**
   - Run `/usr/local/bin/tsubasa-tun -version` and confirm `wire protocol 2` (`313.90-yamabiko`). Wire v1 servers cannot talk to Yamabiko Wire v2 clients.
   - Verify the client password matches `TSUBASA_PASSWORD` in `/etc/tsubasa/tun.env`.
2. **Connected, but no internet egress**
   - Verify `sysctl net.ipv4.ip_forward` equals `1`.
   - If using UFW, run `ufw status verbose` and confirm a forward rule allows traffic `in on tsub0 out on <WAN_IF>` (add via `ufw route allow in on tsub0 out on <WAN_IF>` if missing).
   - Run `nft list tables` and verify a `tsubasa_gw_*` table exists for your TUN subnet.
3. **Stuck on "Connecting" with zero server logs**
   - Confirm your cloud provider security group allows **UDP `15000-15999`** (or your custom hop range) and **TCP `15300`**.
   - Check that `iifname` in `nft list table inet tsubasa_hop` matches `ip -4 route show default` (override with `--wan-if <iface>` if needed).
   - Tail live logs with `journalctl -u tsubasa-tun -f`.
4. **TCP `:15300` fallback with `look=tls` vs standard `TCP/TLS`**
   - On `313.90-yamabiko` (`--look auto`), a single `:15300` TCP socket serves both Chrome 159 `look=tls` clients and standard `TCP/TLS` clients concurrently while sending active HTTPS probes to `-tcp-masquerade`. Ensure `--sni` / `--look-site` is reachable from your VPS if you use `--look quic`.
5. **Checking active transport & security badges**
   - **`UDP+BBR`**: Wire v2 `-streams` + `CapAlong` streaming UDP FEC negotiated (Chrome 159 `look=quic`, `obfs`, or plain).
   - **`TCP/TLS`**: UDP blocked or severely degraded; client fell back automatically to `:15300` (using Chrome 159 `look=tls` or standard `TCP/TLS`).
   - **`Fake-TCP`**: Active on macOS Root TUN Daemon or Windows Admin Service (with user-supplied WinDivert 2.2+).
   - **`PQ` badge**: Confirms 1-RTT FIPS 203 ML-KEM-768 (`CapPQ`) post-quantum hybrid key exchange completed on the session.
