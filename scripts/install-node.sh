#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)
# Upstream source: https://github.com/AFK-in-RL/tsubasa (PolyForm Noncommercial License 1.0.0)
# ==============================================================================
# Yamabiko / Tsubasa 自建节点一体化部署与管理脚本 (v314.03-yamabiko / 一键全功能 + 交互菜单 + Agent 无头模式)
#
# 三种使用模式合一:
#   1. 一键全功能默认部署 (管道或 --yes): 默认开启 UDP :15300 + 端口跳跃 15000-15999 + TCP :15300 自动识别 (look=tls / TCP-TLS / HTTPS 伪装) + Fake-TCP (空闲自动占用 :443，否则回退 :15301) + -look-site www.fastly.com:443 + -firewall 泛洪防护 + unix 控制接口
#   2. 交互式菜单管理 (直接无参运行或 --menu，部署后随时运行 sudo yamabiko-node): 一键部署、秒级开/关 Fake-TCP、切拟态与 SNI、域名证书、Mesh 组网、状态查看、导出三类链接、无损热升级与完整卸载
#   3. Agent / 自动化一键模式 (--yes / --apply / --json / 全量 CLI 参数): 零交互提示、确定退出码、--apply 2 秒改配免重编 Go、--json 输出机器可解析结构化 JSON
#
# 功能特性:
#   - 严格基于上游 AFK-in-RL/tsubasa v314.03 主线（锁定上游 Commit SHA 9d26211，含 v314.03 安全加固：最大流号 DoS/未开 Mesh 崩溃/无界会话 OOM/云元数据 169.254.169.254 SSRF/Mesh 权限收紧，Linux 无 look Fake-TCP 上传 5.7x 提速 121->688Mbps，v313.91/v314.03 多端口 -server-ports / ports=、Wire v2 Cap 28 -renew-flows、64 块 RecvStore、PR #76-#98、CVE-2026-157840 防护、x86_64 AVX2/AES 提速、-firewall nftables 泛洪防护 + OpenNAT + Flowtable、-mesh 私有组网、SIGHUP 0.2s 热升级），默认导出 QUIC 拟态（look=quic）链接并支持 --host/--domain 域名链接，同时完整保留移动/非 Root TCP/TLS 回落、限流 HTTP 伪装与三栈 Fake-TCP 叠加层
#   - 服务端默认全栈自动识别客户端伪装（UDP/Fake-TCP 同端口服务纯流、-obfs、-look quic 与 Fake-TCP TLS；TCP :15300 同端口自动识别 Chrome 159 look=tls、标准 TCP/TLS 与 HTTPS 伪装），开启 -streams、-multi、-fec、-control 与 -firewall
#   - 自动配置持久化 nftables IPv4/IPv6 双栈 UDP 端口跳跃 (默认 15000-15999 -> :15300，priority -92 位于 OpenNAT -95 与 nobodys -90 之间 + filter prerouting -150 陌生源限速)
#   - 默认自动生成自签 ECDSA P-256 证书 (/etc/tsubasa/tls/server.{crt,key}，默认 CN=www.fastly.com，0700 目录 + umask 077 无竞态创建)，开箱即用 UDP + TCP :15300 (look=tls / TCP-TLS / HTTPS 伪装三合一自动回落)；启用 --look quic 时免本地证书直接透传 --look-site 的 Chrome 159 TLS 1.3 握手
#   - 默认自动启用 Fake-TCP 三栈共存 (空闲优先 :443，冲突自动回退 :15301；可用 --faketcp-port 自定义或 --no-faketcp 关闭)
#   - 可选 --mesh / --mesh-new / --mesh-join / --out 启用私有 Mesh 组网与多跳盲中继出口
#   - 可选 --domain 自动申请 Let's Encrypt 证书并开启续签自动重启，或 --cert/--key 复用已有证书
#   - 自动放行本机已启用的 UFW (含 tsub0 -> WAN 转发规则) / firewalld / iptables/ip6tables 的 UDP 与 TCP 端口
#   - 自动适配不同内存 VPS（<=600 MiB: 140MiB + -conn-window 16M + LZ4 zram/swap；<=1200 MiB: 400MiB；>1200 MiB: 省略 GOMEMLIMIT 由上游 heedMemory 自动按 75% 内存/cgroup 调节）
#   - 供应链与输入安全加固：严格 CLI 参数校验、Go 工具链 SHA-256 校验、上游 Git Commit SHA 校验、GOTOOLCHAIN=local、无预测 /tmp 路径、无 shell 展开 hardened systemd 单元 + SIGHUP 0.2s 无损热升级
#   - 自动注册快捷命令 /usr/local/bin/yamabiko-node，部署完毕自动验收并输出全平台通用 (默认 QUIC 拟态)、Fake-TCP 专用与官方原版 v314.03 兼容链接
#
# 用法示例:
#   sudo bash install-node.sh                                         # 交互终端弹出管理菜单；管道/非交互环境自动一键全功能部署
#   sudo bash install-node.sh --yes                                   # 一键全功能部署 (UDP+跳跃+TCP/TLS+自动Fake-TCP+www.fastly.com+-firewall)
#   sudo bash install-node.sh --yes --json                            # Agent 一键全功能部署并输出结构化 JSON 结果
#   sudo yamabiko-node --apply --faketcp-port 443 --sni www.fastly.com --json  # Agent 秒级修改配置并生效 (免重编 Go)
#   sudo yamabiko-node --no-faketcp --yes                             # 一键部署但关闭 Fake-TCP (仅双栈 UDP + TCP/TLS)
#   sudo yamabiko-node --look quic --yes                              # 纯 Chrome 159 TLS 1.3 拟态 + 三栈同服
#   sudo yamabiko-node --mesh /etc/tsubasa/mesh --mesh-new --yes      # 一键部署并初始化 Mesh 私有网络
#   sudo yamabiko-node --upgrade                                      # 无损升级二进制 (>=313.05 且参数未变时走 0.2s 热重载)
#   sudo yamabiko-node --show-link [--json]                           # 打印全平台 / Fake-TCP / 原版兼容分享链接
#   sudo yamabiko-node --status [--json]                              # 查看运行状态、在线用户/流统计与防火墙表
#   sudo yamabiko-node --uninstall                                    # 完整卸载节点服务、nft 表、快捷命令与配置
# ==============================================================================

set -euo pipefail
export PYTHONUTF8=1

# ---------- 默认参数 ----------
TSUBASA_REPO="https://github.com/AFK-in-RL/tsubasa.git"
DEFAULT_TSUBASA_REF="main"
TSUBASA_REF="${DEFAULT_TSUBASA_REF}"
TSUBASA_COMMIT="9d262116bb47a0c2b657286ba4baf90e4cadc79c"
BUILD_VERSION="314.03-yamabiko"
FALLBACK_GO_VER="go1.27.5"
DEFAULT_SNI="www.fastly.com"
DEFAULT_LOOK_SITE="${DEFAULT_SNI}:443"

BIN_PATH="/usr/local/bin/tsubasa-tun"
SELF_INSTALL_PATH="/usr/local/sbin/yamabiko-node"
SELF_LINK_PATH="/usr/local/bin/yamabiko-node"
DOC_DIR="/usr/local/share/doc/tsubasa"
CONF_DIR="/etc/tsubasa"
TLS_DIR="${CONF_DIR}/tls"
DEFAULT_TLS_CERT="${TLS_DIR}/server.crt"
DEFAULT_TLS_KEY="${TLS_DIR}/server.key"
ENV_FILE="${CONF_DIR}/tun.env"
SWAP_MARKER_FILE="${CONF_DIR}/created-swapfile"
HOP_NFT_FILE="${CONF_DIR}/porthop.nft"
CONTROL_SOCK="/run/tsubasa/control.sock"
TUN_SERVICE="/etc/systemd/system/tsubasa-tun.service"
HOP_SERVICE="/etc/systemd/system/tsubasa-porthop.service"
ZRAM_SERVICE="/etc/systemd/system/yamabiko-zram.service"
ZRAM_SCRIPT="/usr/local/sbin/setup-zram.sh"
SWAP_SYSCTL_FILE="/etc/sysctl.d/99-yamabiko-swap.conf"
SYSCTL_FILE="/etc/sysctl.d/99-tsubasa.conf"
CERTBOT_HOOK="/etc/letsencrypt/renewal-hooks/deploy/restart-tsubasa.sh"

ACTION="install"
NON_INTERACTIVE="0"
JSON_OUTPUT="0"
APPLY_ONLY="0"
HAD_CLI_ARGS="0"
PORT="15300"
TCP_PORT=""
FAKETCP_PORT="auto"
HOP_RANGE="15000-15999"
ENABLE_HOP="1"
LOOK="auto"
LOOK_SITE=""
CUSTOM_SNI=""
TUN_ADDR="10.9.0.1/24"
DOMAIN=""
LINK_HOST=""
CERT_PATH=""
KEY_PATH=""
SELF_SIGNED_CERT="0"
TCP_MASQUERADE="https://news.ycombinator.com/"
CUSTOM_PSK=""
RESET_PSK="0"
NODE_NAME=""
WAN_IF=""
PREBUILT_BIN=""
ALLOW_PROTOCOL_UPGRADE="0"
MESH_DIR=""
MESH_JOIN=""
MESH_NEW="0"
MESH_OUT=""
ENABLE_FIREWALL="1"
REF_EXPLICIT="0"
COMMIT_EXPLICIT="0"
PORT_EXPLICIT="0"
TCP_PORT_EXPLICIT="0"
FAKETCP_PORT_EXPLICIT="0"
LOOK_EXPLICIT="0"
LOOK_SITE_EXPLICIT="0"
CUSTOM_SNI_EXPLICIT="0"
MASQUERADE_EXPLICIT="0"
HOP_EXPLICIT="0"
TUN_ADDR_EXPLICIT="0"
MESH_DIR_EXPLICIT="0"
MESH_OUT_EXPLICIT="0"
FIREWALL_EXPLICIT="0"
LINK_HOST_EXPLICIT="0"

WORK_TMP_DIR=""
BUILD_TMP_DIR=""
TEMP_SWAP_FILE=""

# ---------- 终端输出辅助 ----------
if [[ -t 1 ]]; then
    C_BLUE='\033[1;34m'
    C_GREEN='\033[1;32m'
    C_YELLOW='\033[1;33m'
    C_RED='\033[1;31m'
    C_CYAN='\033[1;36m'
    C_BOLD='\033[1m'
    C_RESET='\033[0m'
else
    C_BLUE='' C_GREEN='' C_YELLOW='' C_RED='' C_CYAN='' C_BOLD='' C_RESET=''
fi

info() {
    if [[ "${JSON_OUTPUT}" == "1" ]]; then
        printf "${C_BLUE}[INFO]${C_RESET} %s\n" "$*" >&2
    else
        printf "${C_BLUE}[INFO]${C_RESET} %s\n" "$*"
    fi
}
ok() {
    if [[ "${JSON_OUTPUT}" == "1" ]]; then
        printf "${C_GREEN}[ OK ]${C_RESET} %s\n" "$*" >&2
    else
        printf "${C_GREEN}[ OK ]${C_RESET} %s\n" "$*"
    fi
}
warn() {
    if [[ "${JSON_OUTPUT}" == "1" ]]; then
        printf "${C_YELLOW}[WARN]${C_RESET} %s\n" "$*" >&2
    else
        printf "${C_YELLOW}[WARN]${C_RESET} %s\n" "$*"
    fi
}
err()  { printf "${C_RED}[ERR ]${C_RESET} %s\n" "$*" >&2; }
die()  { err "$*"; exit 1; }

ensure_work_tmp_dir() {
    if [[ -z "${WORK_TMP_DIR}" || ! -d "${WORK_TMP_DIR}" ]]; then
        WORK_TMP_DIR="$(umask 077 && mktemp -d "${TMPDIR:-/tmp}/tsubasa-install.XXXXXXXXXX")"
        chmod 0700 "${WORK_TMP_DIR}"
    fi
}

cleanup() {
    if [[ -n "${TEMP_SWAP_FILE}" && -f "${TEMP_SWAP_FILE}" ]]; then
        swapoff "${TEMP_SWAP_FILE}" 2>/dev/null || true
        rm -f "${TEMP_SWAP_FILE}" 2>/dev/null || true
    fi
    if [[ -n "${BUILD_TMP_DIR}" && -d "${BUILD_TMP_DIR}" ]]; then
        rm -rf "${BUILD_TMP_DIR}" 2>/dev/null || true
    fi
    if [[ -n "${WORK_TMP_DIR}" && -d "${WORK_TMP_DIR}" ]]; then
        rm -rf "${WORK_TMP_DIR}" 2>/dev/null || true
    fi
}
trap cleanup EXIT

usage() {
    cat <<'EOF'
Yamabiko / Tsubasa 自建节点一体化部署与管理脚本 (v314.03-yamabiko)

用法:
  sudo bash install-node.sh                 # 交互终端: 启动中文管理菜单；管道/非交互: 一键全功能部署
  sudo bash install-node.sh --yes [选项]    # 一键全功能部署 (UDP+跳跃+TCP/TLS+Fake-TCP+防火墙，零交互)
  sudo yamabiko-node [选项]                 # 部署完成后可直接用 yamabiko-node 呼出菜单或执行任意命令

运行模式 / Agent 自动化选项:
  -y, --yes                非交互一键全功能部署 (适合脚本与 AI Agent，绝不弹出提示)
  --menu                   强制启动交互式中文管理菜单
  --apply                  秒级修改当前已安装节点配置并生效 (复用现有二进制，免重编 Go)
  --json                   以机器可解析的 JSON 输出结果 (支持 --show-link / --status / --yes / --apply / --upgrade)

安装 / 配置选项:
  --port <端口>            主监听 UDP 端口 (默认: 15300)
  --tcp-port <端口>        TCP 监听端口 (默认与 --port 相同；同端口自动识别 Chrome 159 look=tls、TCP/TLS 与 HTTPS 伪装)
  --faketcp-port <auto|端口|段|none>
                           Fake-TCP 监听端口或范围 (默认: auto，空闲优先 :443，冲突回退 :15301；支持 1-65535 或 ≤64 端口段；传 none 关闭)
  --no-faketcp             关闭 Fake-TCP (等价于 --faketcp-port none)
  --sni <域名>             自签 TLS 证书 CN / 默认拟态伪装域名 (默认: www.fastly.com；支持 TLS 1.3 + HTTP/3 + PQ)
  --look <auto|none|quic>  拟态与 TCP 回落模式 (默认: auto；v314.03 全栈自动识别全部客户端伪装并默认导出 look=quic 链接；quic 免本地证书直接透传 --look-site；none 导出传统 obfs=tls)
  --look-site <host:port>  主动探测伪装目标站点 (启用 Fake-TCP 或 --look quic 时默认 <sni>:443，即 www.fastly.com:443)
  --hop <起始-结束>        UDP 端口跳跃范围 (默认: 15000-15999；nftables priority -92 + 陌生源限速)
  --no-hop                 禁用 UDP 端口跳跃
  --firewall               启用 tsubasa-tun 内置 nftables 泛洪防护/OpenNAT/Flowtable/CVE-2021-3773 隔离 (默认开启)
  --no-firewall            禁用 tsubasa-tun 内置 nftables 规则 (传递 -firewall=false)
  --mesh <目录|none>       启用私有 Mesh 网络目录 (例如 /etc/tsubasa/mesh；未初始化时需配合 --mesh-new 或 --mesh-join；传 none 关闭)
  --mesh-new               在 --mesh 目录初始化新的 Mesh 网络 (仅打印一次 Owner 根密钥，请离线妥善备份)
  --mesh-join <口令>       使用 tsubasa-join:... 或 tsubasa-share:... 口令加入已有 Mesh 网络 (推荐环境变量 TSUBASA_MESH_JOIN)
  --out <目标|none>        配合 --mesh 使用，指定客户端外网出口节点 (格式: NAME 或 BY>NAME；传 none 恢复直出)
  --host <域名|IP|auto>    分享链接中使用的连接域名或公网 IP (支持 DDNS / 自定义域名，无需 Certbot；传 auto 恢复自动检测公网 IP)
  --domain <域名>          通过 Certbot 自动签发 Let's Encrypt 证书，并自动作为分享链接连接域名 (不传则自动生成自签 ECDSA P-256 证书)
  --cert <路径>            复用已有 TLS 证书链绝对路径 (需配合 --key)
  --key <路径>             复用已有 TLS 私钥绝对路径 (需配合 --cert)
  --masquerade <URL>       非 tsubasa TCP/TLS 主动探测伪装反代目标 (别名 --masquerade-url；默认: https://news.ycombinator.com/；空串禁用)
  --masquerade-url <URL>   同 --masquerade
  --psk <密钥>             指定连接密钥 (推荐环境变量 TSUBASA_PSK；默认自动生成 32 位强密钥)
  --reset-psk              重装时强制重新生成连接密钥
  --name <备注名>          分享链接 #后的节点名称 (默认自动检测地区/主机名)
  --tun-addr <CIDR>        服务端 TUN 网段 (默认: 10.9.0.1/24)
  --wan-if <网卡名>        手动指定公网出口网卡 (默认自动识别默认路由网卡)
  --ref <tag/branch>       上游 tsubasa 源码版本 (默认: main；自定义时需同时指定 --commit)
  --commit <40位SHA>       锁定上游 tsubasa Git Commit SHA (默认锁定 v314.03 上游提交 9d26211)
  --binary <路径>          直接使用预编译好的 tsubasa-tun 二进制 (跳过 Go 编译；支持原地传入 /usr/local/bin/tsubasa-tun)

运维动作:
  --upgrade                无损升级服务端二进制 (旧版 >=313.05 且参数/单元未变时自动走 0.2s systemctl reload 热升级)
  --allow-protocol-upgrade 配合 --upgrade 使用，确认从 Wire Protocol v1 跨代升级至 v2 (将断开旧版 v1 客户端)
  --show-link              打印当前节点的全部导入链接 (默认 QUIC 通用三栈 / Fake-TCP 专用 / 官方原版 v314.03 兼容)
  --status                 查看服务状态、控制面用户/流统计、nftables 防火墙表、Mesh 节点、虚拟网卡与日志
  --uninstall              完整卸载 tsubasa-tun、快捷命令、端口跳跃服务、全部残留 nft 表、zram/swap 与配置文件
  -h, --help               显示本帮助信息
EOF
}

parse_args() {
    if [[ $# -gt 0 ]]; then
        HAD_CLI_ARGS="1"
    fi
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -y|--yes)     NON_INTERACTIVE="1"; shift ;;
            --menu)       ACTION="menu"; shift ;;
            --apply)      ACTION="upgrade"; APPLY_ONLY="1"; NON_INTERACTIVE="1"; shift ;;
            --json)       JSON_OUTPUT="1"; NON_INTERACTIVE="1"; shift ;;
            --port)       [[ $# -ge 2 ]] || die "--port 需要参数"; PORT="$2"; PORT_EXPLICIT="1"; shift 2 ;;
            --tcp-port)   [[ $# -ge 2 ]] || die "--tcp-port 需要参数"; TCP_PORT="$2"; TCP_PORT_EXPLICIT="1"; shift 2 ;;
            --faketcp-port) [[ $# -ge 2 ]] || die "--faketcp-port 需要参数"; FAKETCP_PORT="$2"; [[ "${FAKETCP_PORT}" == "none" ]] && FAKETCP_PORT=""; FAKETCP_PORT_EXPLICIT="1"; shift 2 ;;
            --no-faketcp) FAKETCP_PORT=""; FAKETCP_PORT_EXPLICIT="1"; shift ;;
            --look)       [[ $# -ge 2 ]] || die "--look 需要参数"; LOOK="$2"; LOOK_EXPLICIT="1"; shift 2 ;;
            --look-site)  [[ $# -ge 2 ]] || die "--look-site 需要参数"; LOOK_SITE="$2"; LOOK_SITE_EXPLICIT="1"; shift 2 ;;
            --sni)        [[ $# -ge 2 ]] || die "--sni 需要参数"; CUSTOM_SNI="$2"; CUSTOM_SNI_EXPLICIT="1"; shift 2 ;;
            --hop)        [[ $# -ge 2 ]] || die "--hop 需要参数"; HOP_RANGE="$2"; ENABLE_HOP="1"; HOP_EXPLICIT="1"; shift 2 ;;
            --no-hop)     ENABLE_HOP="0"; HOP_EXPLICIT="1"; shift ;;
            --firewall)   ENABLE_FIREWALL="1"; FIREWALL_EXPLICIT="1"; shift ;;
            --no-firewall) ENABLE_FIREWALL="0"; FIREWALL_EXPLICIT="1"; shift ;;
            --mesh)       [[ $# -ge 2 ]] || die "--mesh 需要参数"; MESH_DIR="$2"; [[ "${MESH_DIR}" == "none" ]] && MESH_DIR=""; MESH_DIR_EXPLICIT="1"; shift 2 ;;
            --mesh-join)  [[ $# -ge 2 ]] || die "--mesh-join 需要参数"; MESH_JOIN="$2"; shift 2 ;;
            --mesh-new)   MESH_NEW="1"; shift ;;
            --out)        [[ $# -ge 2 ]] || die "--out 需要参数"; MESH_OUT="$2"; [[ "${MESH_OUT}" == "none" ]] && MESH_OUT=""; MESH_OUT_EXPLICIT="1"; shift 2 ;;
            --host)       [[ $# -ge 2 ]] || die "--host 需要参数"; LINK_HOST="$2"; [[ "${LINK_HOST}" == "auto" || "${LINK_HOST}" == "ip" ]] && LINK_HOST=""; LINK_HOST_EXPLICIT="1"; shift 2 ;;
            --domain)     [[ $# -ge 2 ]] || die "--domain 需要参数"; DOMAIN="$2"; shift 2 ;;
            --cert)       [[ $# -ge 2 ]] || die "--cert 需要参数"; CERT_PATH="$2"; shift 2 ;;
            --key)        [[ $# -ge 2 ]] || die "--key 需要参数"; KEY_PATH="$2"; shift 2 ;;
            --masquerade|--masquerade-url) [[ $# -ge 2 ]] || die "$1 需要参数"; TCP_MASQUERADE="$2"; MASQUERADE_EXPLICIT="1"; shift 2 ;;
            --psk)        [[ $# -ge 2 ]] || die "--psk 需要参数"; CUSTOM_PSK="$2"; shift 2 ;;
            --reset-psk)  RESET_PSK="1"; shift ;;
            --name)       [[ $# -ge 2 ]] || die "--name 需要参数"; NODE_NAME="$2"; shift 2 ;;
            --tun-addr)   [[ $# -ge 2 ]] || die "--tun-addr 需要参数"; TUN_ADDR="$2"; TUN_ADDR_EXPLICIT="1"; shift 2 ;;
            --wan-if)     [[ $# -ge 2 ]] || die "--wan-if 需要参数"; WAN_IF="$2"; shift 2 ;;
            --ref)        [[ $# -ge 2 ]] || die "--ref 需要参数"; TSUBASA_REF="$2"; REF_EXPLICIT="1"; shift 2 ;;
            --commit)     [[ $# -ge 2 ]] || die "--commit 需要参数"; TSUBASA_COMMIT="$2"; COMMIT_EXPLICIT="1"; shift 2 ;;
            --binary)     [[ $# -ge 2 ]] || die "--binary 需要参数"; PREBUILT_BIN="$2"; shift 2 ;;
            --upgrade)    ACTION="upgrade"; shift ;;
            --allow-protocol-upgrade) ALLOW_PROTOCOL_UPGRADE="1"; shift ;;
            --show-link)  ACTION="show-link"; shift ;;
            --status)     ACTION="status"; shift ;;
            --uninstall)  ACTION="uninstall"; shift ;;
            -h|--help)    usage; exit 0 ;;
            *)            die "未知参数: $1 (使用 --help 查看帮助)" ;;
        esac
    done

    # 若以无参交互方式运行在 TTY 中，默认进入交互菜单；非交互管道/带参则零提示直接执行
    if [[ "${HAD_CLI_ARGS}" == "0" && "${NON_INTERACTIVE}" != "1" && -t 0 && -t 1 ]]; then
        ACTION="menu"
    fi
    if [[ "${APPLY_ONLY}" == "1" && -z "${PREBUILT_BIN}" ]]; then
        [[ -x "${BIN_PATH}" ]] || die "--apply 需要已安装的 ${BIN_PATH}；首次部署请使用 --yes 或 --menu"
        PREBUILT_BIN="${BIN_PATH}"
    fi

    # 优先使用 --psk / --mesh-join，否则从环境变量读取，避免敏感凭据暴露在 ps 进程参数中
    if [[ -z "${CUSTOM_PSK}" && -n "${TSUBASA_PSK:-}" ]]; then
        CUSTOM_PSK="${TSUBASA_PSK}"
    fi
    if [[ -z "${MESH_JOIN}" && -n "${TSUBASA_MESH_JOIN:-}" ]]; then
        MESH_JOIN="${TSUBASA_MESH_JOIN}"
    fi
}

# ---------- 基础检查与严格输入校验 ----------
require_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        die "请使用 root 权限运行本脚本 (例如: sudo bash $0)"
    fi
}

require_linux_systemd() {
    [[ "$(uname -s)" == "Linux" ]] || die "本脚本仅支持 Linux 服务器"
    command -v systemctl >/dev/null 2>&1 || die "未检测到 systemd，当前系统暂不支持自动托管服务"
    [[ -c /dev/net/tun ]] || die "未检测到 /dev/net/tun 设备，请在 VPS 面板中开启 TUN/TAP 支持"
}

match_strict() {
    local val="$1" re="$2"
    [[ "${val}" != *$'\n'* && "${val}" != *$'\r'* && ! "${val}" =~ [[:cntrl:]] && "${val}" =~ ${re} ]]
}

validate_no_traversal() {
    local val="$1"
    [[ "${val}" != *".."* ]]
}

validate_port() {
    local p="$1"
    match_strict "${p}" '^[0-9]{1,5}$' && (( 10#${p} >= 1 && 10#${p} <= 65535 ))
}

validate_faketcp_port() {
    local v="$1"
    if match_strict "${v}" '^([0-9]{1,5})$'; then
        validate_port "${v}"
        return $?
    fi
    if match_strict "${v}" '^([0-9]{1,5})-([0-9]{1,5})$'; then
        local lo="${BASH_REMATCH[1]}" hi="${BASH_REMATCH[2]}"
        (( 10#${lo} >= 1 && 10#${hi} <= 65535 && 10#${lo} <= 10#${hi} && (10#${hi} - 10#${lo} + 1) <= 64 ))
        return $?
    fi
    return 1
}

port_overlaps_spec() {
    local p="$1" spec="$2"
    if [[ "${spec}" == *-* ]]; then
        local lo="${spec%-*}" hi="${spec#*-}"
        (( 10#${p} >= 10#${lo} && 10#${p} <= 10#${hi} ))
    else
        (( 10#${p} == 10#${spec} ))
    fi
}

validate_look_site() {
    local s="$1"
    match_strict "${s}" '^([A-Za-z0-9.-]+):([0-9]{1,5})$' || return 1
    local host="${BASH_REMATCH[1]}" port="${BASH_REMATCH[2]}"
    [[ ! "${host}" =~ ^[0-9.]+$ ]] && validate_domain "${host}" && validate_port "${port}"
}

validate_domain() {
    local d="$1"
    (( ${#d} >= 3 && ${#d} <= 253 )) \
        && validate_no_traversal "${d}" \
        && match_strict "${d}" '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$'
}

validate_abs_path() {
    local p="$1"
    validate_no_traversal "${p}" && match_strict "${p}" '^/[A-Za-z0-9_./+@-]+$'
}

validate_bin_path() {
    local p="$1"
    validate_no_traversal "${p}" && match_strict "${p}" '^[A-Za-z0-9_./+@-]+$'
}

validate_masquerade_url() {
    local u="$1"
    validate_no_traversal "${u}" \
        && match_strict "${u}" '^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$'
}

validate_tun_addr() {
    local cidr_list="$1"
    match_strict "${cidr_list}" '^[0-9a-fA-F.:]+/[0-9]{1,3}(,[0-9a-fA-F.:]+/[0-9]{1,3})*$' || return 1
    local part
    local -a parts
    IFS=',' read -r -a parts <<< "${cidr_list}"
    for part in "${parts[@]}"; do
        if [[ "${part}" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})/([0-9]{1,2})$ ]]; then
            local o1="${BASH_REMATCH[1]}" o2="${BASH_REMATCH[2]}" o3="${BASH_REMATCH[3]}" o4="${BASH_REMATCH[4]}" pfx="${BASH_REMATCH[5]}"
            (( 10#${o1} <= 255 && 10#${o2} <= 255 && 10#${o3} <= 255 && 10#${o4} <= 255 && 10#${pfx} >= 1 && 10#${pfx} <= 32 )) || return 1
        elif [[ "${part}" == *:* ]]; then
            if command -v python3 >/dev/null 2>&1; then
                python3 -c 'import ipaddress, sys; ipaddress.ip_interface(sys.argv[1])' "${part}" >/dev/null 2>&1 || return 1
            else
                [[ "${part}" =~ ^[0-9a-fA-F:]+/([0-9]{1,3})$ ]] || return 1
                (( 10#${BASH_REMATCH[1]} >= 1 && 10#${BASH_REMATCH[1]} <= 128 )) || return 1
            fi
        else
            return 1
        fi
    done
    return 0
}

validate_psk() {
    local p="$1"
    match_strict "${p}" '^[A-Za-z0-9._~+-]{8,128}$'
}

validate_wan_if() {
    local dev="$1"
    validate_no_traversal "${dev}" && match_strict "${dev}" '^[A-Za-z0-9][A-Za-z0-9._:@-]{0,14}$'
}

validate_git_ref() {
    local r="$1"
    validate_no_traversal "${r}" && match_strict "${r}" '^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$'
}

validate_git_commit() {
    local c="$1"
    match_strict "${c}" '^[0-9a-fA-F]{40}$'
}

validate_node_name() {
    local n="$1"
    [[ "${n}" != *$'\n'* && "${n}" != *$'\r'* && ! "${n}" =~ [[:cntrl:]] ]] \
        && [[ ! "${n}" =~ [\$\`\"\'\\\%\#\?\&/\;\|\<\>] ]] \
        && (( ${#n} <= 128 ))
}

validate_mesh_out() {
    local v="$1"
    validate_no_traversal "${v}" && match_strict "${v}" '^[A-Za-z0-9._-]+(>[A-Za-z0-9._-]+)?$'
}

validate_mesh_join_line() {
    local line="$1"
    (( ${#line} >= 45 && ${#line} <= 2048 )) \
        && match_strict "${line}" '^tsubasa-(join|share):[A-Za-z0-9_-]+$'
}

warn_blocked_look_site() {
    local site="${1:-}"
    [[ -n "${site}" ]] || return 0
    local host="${site%:*}"
    host="$(printf '%s' "${host}" | tr '[:upper:]' '[:lower:]')"
    case "${host}" in
        www.google.com|google.com|www.youtube.com|youtube.com|www.facebook.com|facebook.com)
            warn "伪装站点 ${site} 的 SNI 在部分审查网络下会被直接丢弃并封禁客户端 IP:端口 3 分钟；建议改用 www.fastly.com:443、developer.mozilla.org:443 或 www.bing.com:443"
            ;;
    esac
}

validate_exec_token() {
    local tok="$1"
    validate_no_traversal "${tok}" && {
        match_strict "${tok}" '^[A-Za-z0-9._:/+@=,-]+$' \
        || match_strict "${tok}" '^[A-Za-z0-9._-]+>[A-Za-z0-9._-]+$'
    }
}

validate_supply_chain_inputs() {
    validate_git_ref "${TSUBASA_REF}" || die "无效上游 Git ref: ${TSUBASA_REF}"
    if [[ "${REF_EXPLICIT}" == "1" && "${TSUBASA_REF}" != "${DEFAULT_TSUBASA_REF}" && "${COMMIT_EXPLICIT}" != "1" ]]; then
        die "自定义 --ref (${TSUBASA_REF}) 时必须同时通过 --commit <40位SHA> 锁定上游提交哈希"
    fi
    validate_git_commit "${TSUBASA_COMMIT}" || die "无效上游提交哈希 (--commit 须为 40 位十六进制 SHA): ${TSUBASA_COMMIT}"
    if [[ -n "${PREBUILT_BIN}" ]]; then
        validate_bin_path "${PREBUILT_BIN}" || die "无效 --binary 路径 (禁止空白/特殊字符/..): ${PREBUILT_BIN}"
        [[ -f "${PREBUILT_BIN}" ]] || die "预编译二进制不存在: ${PREBUILT_BIN}"
    fi
}

tcp_port_is_free_for_faketcp() {
    local cand="$1"
    if port_overlaps_spec "${PORT}" "${cand}" || port_overlaps_spec "${TCP_PORT:-${PORT}}" "${cand}"; then
        return 1
    fi
    if command -v ss >/dev/null 2>&1; then
        if ss -H -tlnp 2>/dev/null | grep -E "(:|\])${cand}[[:space:]]" | grep -vq "tsubasa-tun"; then
            return 1
        fi
    fi
    return 0
}

resolve_default_faketcp_port() {
    if [[ "${FAKETCP_PORT}" != "auto" ]]; then
        return 0
    fi
    local cand
    for cand in 443 15301 8443 24443; do
        if tcp_port_is_free_for_faketcp "${cand}"; then
            FAKETCP_PORT="${cand}"
            if [[ "${cand}" == "443" ]]; then
                info "自动全功能模式: TCP :443 空闲，默认开启 Fake-TCP :443"
            else
                info "自动全功能模式: TCP :443 已被其他服务占用，Fake-TCP 自动选用空闲端口 :${cand} (可用 --faketcp-port 指定或 --no-faketcp 关闭)"
            fi
            return 0
        fi
    done
    FAKETCP_PORT=""
    warn "自动全功能模式: 候选 Fake-TCP 端口 (443/15301/8443/24443) 均已被占用，已跳过 Fake-TCP（可用 --faketcp-port 手动指定）"
}

validate_inputs() {
    validate_port "${PORT}" || die "无效监听端口: ${PORT}"
    if [[ -n "${TCP_PORT}" ]]; then
        validate_port "${TCP_PORT}" || die "无效 TCP 端口: ${TCP_PORT}"
    else
        TCP_PORT="${PORT}"
    fi
    resolve_default_faketcp_port
    if [[ "${LOOK}" != "auto" && "${LOOK}" != "none" && "${LOOK}" != "quic" ]]; then
        die "无效拟态模式 (--look 仅支持 auto、none 或 quic): ${LOOK}"
    fi
    if [[ -n "${CUSTOM_SNI}" ]]; then
        validate_domain "${CUSTOM_SNI}" || die "无效伪装域名 (--sni 须为合法域名，如 ${DEFAULT_SNI}): ${CUSTOM_SNI}"
        warn_blocked_look_site "${CUSTOM_SNI}:443"
    fi
    if [[ "${LOOK}" == "quic" && ( -n "${DOMAIN}" || -n "${CERT_PATH}" || -n "${KEY_PATH}" ) ]]; then
        die "--look quic 模式下不可同时指定 --domain/--cert/--key（TCP 回落直接模拟 --look-site 的 TLS 1.3 证书与握手）"
    fi
    if [[ "${LOOK}" == "quic" || -n "${FAKETCP_PORT}" ]]; then
        if [[ -z "${LOOK_SITE}" ]]; then
            LOOK_SITE="${CUSTOM_SNI:+${CUSTOM_SNI}:443}"
            LOOK_SITE="${LOOK_SITE:-${DEFAULT_LOOK_SITE}}"
        fi
        validate_look_site "${LOOK_SITE}" || die "无效伪装站点 (--look-site 须为合法域名:端口，如 ${DEFAULT_LOOK_SITE}): ${LOOK_SITE}"
    elif [[ -n "${LOOK_SITE}" ]]; then
        validate_look_site "${LOOK_SITE}" || die "无效伪装站点 (--look-site 须为合法域名:端口，如 ${DEFAULT_LOOK_SITE}): ${LOOK_SITE}"
    fi
    if [[ -n "${FAKETCP_PORT}" ]]; then
        validate_faketcp_port "${FAKETCP_PORT}" || die "无效 Fake-TCP 端口 (--faketcp-port 须为 auto、none、1-65535 单端口或不超过 64 个端口的 FIRST-LAST 区间): ${FAKETCP_PORT}"
        if port_overlaps_spec "${PORT}" "${FAKETCP_PORT}" || port_overlaps_spec "${TCP_PORT}" "${FAKETCP_PORT}"; then
            die "--faketcp-port (${FAKETCP_PORT}) 不能与 --port (${PORT}) 或 --tcp-port (${TCP_PORT}) 重叠"
        fi
    fi
    if [[ "${ENABLE_HOP}" == "1" ]]; then
        if ! match_strict "${HOP_RANGE}" '^([0-9]{1,5})-([0-9]{1,5})$'; then
            die "无效端口跳跃区间: ${HOP_RANGE} (格式示例: 15000-15999)"
        fi
        local lo="${BASH_REMATCH[1]}"
        local hi="${BASH_REMATCH[2]}"
        if (( 10#${lo} < 1 || 10#${hi} > 65535 || 10#${lo} >= 10#${hi} )); then
            die "无效端口跳跃范围: ${HOP_RANGE}"
        fi
    fi
    if [[ -n "${LINK_HOST}" ]]; then
        if ! validate_domain "${LINK_HOST}" && ! match_strict "${LINK_HOST}" '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' && ! match_strict "${LINK_HOST}" '^[0-9A-Fa-f:]+$'; then
            die "无效连接地址 (--host 须为合法域名、IPv4、IPv6 或 auto): ${LINK_HOST}"
        fi
    fi
    if [[ -n "${DOMAIN}" ]]; then
        validate_domain "${DOMAIN}" || die "无效域名 (--domain 拒绝非法字符或路径穿越): ${DOMAIN}"
    fi
    if [[ -n "${CERT_PATH}" || -n "${KEY_PATH}" ]]; then
        [[ -n "${CERT_PATH}" && -n "${KEY_PATH}" ]] || die "--cert 与 --key 必须同时提供"
        validate_abs_path "${CERT_PATH}" || die "无效证书绝对路径 (--cert): ${CERT_PATH}"
        validate_abs_path "${KEY_PATH}" || die "无效私钥绝对路径 (--key): ${KEY_PATH}"
        [[ -f "${CERT_PATH}" ]] || die "证书文件不存在: ${CERT_PATH}"
        [[ -f "${KEY_PATH}" ]] || die "私钥文件不存在: ${KEY_PATH}"
    fi
    if [[ -n "${TCP_MASQUERADE}" ]]; then
        validate_masquerade_url "${TCP_MASQUERADE}" || die "无效伪装反代目标 URL (--masquerade 须为合法 http(s):// URL 且不含空白/特殊字符): ${TCP_MASQUERADE}"
    fi
    validate_tun_addr "${TUN_ADDR}" || die "无效 TUN 网段 (--tun-addr): ${TUN_ADDR}"
    if [[ -n "${CUSTOM_PSK}" ]]; then
        validate_psk "${CUSTOM_PSK}" || die "无效连接密钥 (--psk/TSUBASA_PSK 须为 8-128 位且仅含字母、数字或 ._~+-)"
    fi
    if [[ -n "${WAN_IF}" ]]; then
        validate_wan_if "${WAN_IF}" || die "无效出口网卡名 (--wan-if): ${WAN_IF}"
    fi
    if [[ -n "${NODE_NAME}" ]]; then
        validate_node_name "${NODE_NAME}" || die "无效节点备注名 (--name 禁止换行、控制字符及特殊符号)"
    fi
    if [[ -n "${MESH_DIR}" ]]; then
        validate_abs_path "${MESH_DIR}" || die "无效 Mesh 目录绝对路径 (--mesh): ${MESH_DIR}"
    fi
    if [[ "${MESH_NEW}" == "1" && -n "${MESH_JOIN}" ]]; then
        die "--mesh-new 与 --mesh-join 不能同时使用"
    fi
    if [[ ( "${MESH_NEW}" == "1" || -n "${MESH_JOIN}" ) && -z "${MESH_DIR}" ]]; then
        die "--mesh-new / --mesh-join 必须同时指定 --mesh <目录>"
    fi
    if [[ -n "${MESH_JOIN}" ]]; then
        validate_mesh_join_line "${MESH_JOIN}" || die "无效 Mesh 加入/分享口令 (须以 tsubasa-join: 或 tsubasa-share: 开头)"
    fi
    if [[ -n "${MESH_OUT}" ]]; then
        validate_mesh_out "${MESH_OUT}" || die "无效 --out 目标 (--out 须为 NAME 或 BY>NAME): ${MESH_OUT}"
        [[ -n "${MESH_DIR}" ]] || die "--out 必须配合 --mesh <目录> 使用"
    fi
    warn_blocked_look_site "${LOOK_SITE}"
    validate_supply_chain_inputs
}

validate_upgrade_inputs() {
    if [[ "${PORT_EXPLICIT}" == "1" ]]; then
        validate_port "${PORT}" || die "无效监听端口: ${PORT}"
    fi
    if [[ -n "${TCP_PORT}" ]]; then
        validate_port "${TCP_PORT}" || die "无效 TCP 端口: ${TCP_PORT}"
    fi
    if [[ "${LOOK}" != "auto" && "${LOOK}" != "none" && "${LOOK}" != "quic" ]]; then
        die "无效拟态模式 (--look 仅支持 auto、none 或 quic): ${LOOK}"
    fi
    if [[ -n "${CUSTOM_SNI}" ]]; then
        validate_domain "${CUSTOM_SNI}" || die "无效伪装域名 (--sni 须为合法域名，如 ${DEFAULT_SNI}): ${CUSTOM_SNI}"
        warn_blocked_look_site "${CUSTOM_SNI}:443"
    fi
    if [[ "${LOOK}" == "quic" && ( -n "${DOMAIN}" || -n "${CERT_PATH}" || -n "${KEY_PATH}" ) ]]; then
        die "--look quic 模式下不可同时指定 --domain/--cert/--key（TCP 回落直接模拟 --look-site 的 TLS 1.3 证书与握手）"
    fi
    if [[ -n "${LOOK_SITE}" ]]; then
        validate_look_site "${LOOK_SITE}" || die "无效伪装站点 (--look-site): ${LOOK_SITE}"
    fi
    if [[ "${FAKETCP_PORT_EXPLICIT}" == "1" && -n "${FAKETCP_PORT}" && "${FAKETCP_PORT}" != "auto" ]]; then
        validate_faketcp_port "${FAKETCP_PORT}" || die "无效 Fake-TCP 端口 (--faketcp-port): ${FAKETCP_PORT}"
    fi
    if [[ "${TUN_ADDR_EXPLICIT}" == "1" ]]; then
        validate_tun_addr "${TUN_ADDR}" || die "无效 TUN 网段 (--tun-addr): ${TUN_ADDR}"
    fi
    if [[ "${HOP_EXPLICIT}" == "1" && "${ENABLE_HOP}" == "1" ]]; then
        if ! match_strict "${HOP_RANGE}" '^([0-9]{1,5})-([0-9]{1,5})$'; then
            die "无效端口跳跃区间: ${HOP_RANGE}"
        fi
        local lo="${BASH_REMATCH[1]}" hi="${BASH_REMATCH[2]}"
        if (( 10#${lo} < 1 || 10#${hi} > 65535 || 10#${lo} >= 10#${hi} )); then
            die "无效端口跳跃范围: ${HOP_RANGE}"
        fi
    fi
    if [[ -n "${LINK_HOST}" ]]; then
        if ! validate_domain "${LINK_HOST}" && ! match_strict "${LINK_HOST}" '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' && ! match_strict "${LINK_HOST}" '^[0-9A-Fa-f:]+$'; then
            die "无效连接地址 (--host 须为合法域名、IPv4、IPv6 或 auto): ${LINK_HOST}"
        fi
    fi
    if [[ -n "${DOMAIN}" ]]; then
        validate_domain "${DOMAIN}" || die "无效域名 (--domain): ${DOMAIN}"
    fi
    if [[ -n "${CERT_PATH}" || -n "${KEY_PATH}" ]]; then
        [[ -n "${CERT_PATH}" && -n "${KEY_PATH}" ]] || die "--cert 与 --key 必须同时提供"
        validate_abs_path "${CERT_PATH}" || die "无效证书绝对路径 (--cert): ${CERT_PATH}"
        validate_abs_path "${KEY_PATH}" || die "无效私钥绝对路径 (--key): ${KEY_PATH}"
        [[ -f "${CERT_PATH}" ]] || die "证书文件不存在: ${CERT_PATH}"
        [[ -f "${KEY_PATH}" ]] || die "私钥文件不存在: ${KEY_PATH}"
    fi
    if [[ -n "${TCP_MASQUERADE}" ]]; then
        validate_masquerade_url "${TCP_MASQUERADE}" || die "无效伪装反代目标 URL (--masquerade/--masquerade-url): ${TCP_MASQUERADE}"
    fi
    if [[ -n "${WAN_IF}" ]]; then
        validate_wan_if "${WAN_IF}" || die "无效出口网卡名 (--wan-if): ${WAN_IF}"
    fi
    if [[ -n "${NODE_NAME}" ]]; then
        validate_node_name "${NODE_NAME}" || die "无效节点备注名 (--name)"
    fi
    if [[ -n "${MESH_DIR}" ]]; then
        validate_abs_path "${MESH_DIR}" || die "无效 Mesh 目录绝对路径 (--mesh): ${MESH_DIR}"
    fi
    if [[ "${MESH_NEW}" == "1" && -n "${MESH_JOIN}" ]]; then
        die "--mesh-new 与 --mesh-join 不能同时使用"
    fi
    if [[ -n "${MESH_JOIN}" ]]; then
        validate_mesh_join_line "${MESH_JOIN}" || die "无效 Mesh 加入/分享口令 (须以 tsubasa-join: 或 tsubasa-share: 开头)"
    fi
    if [[ -n "${MESH_OUT}" ]]; then
        validate_mesh_out "${MESH_OUT}" || die "无效 --out 目标 (--out 须为 NAME 或 BY>NAME): ${MESH_OUT}"
    fi
    warn_blocked_look_site "${LOOK_SITE}"
    validate_supply_chain_inputs
}

detect_arch() {
    case "$(uname -m)" in
        x86_64|amd64)   echo "amd64" ;;
        aarch64|arm64)  echo "arm64" ;;
        *)              die "暂不支持的 CPU 架构: $(uname -m)" ;;
    esac
}

detect_wan_if() {
    if [[ -n "${WAN_IF}" ]]; then
        validate_wan_if "${WAN_IF}" || die "无效出口网卡名: ${WAN_IF}"
        ip link show dev "${WAN_IF}" >/dev/null 2>&1 || die "指定网卡不存在: ${WAN_IF}"
        return
    fi
    WAN_IF="$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    if [[ -z "${WAN_IF}" ]]; then
        WAN_IF="$(ip route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    fi
    [[ -n "${WAN_IF}" ]] || die "无法自动识别公网出口网卡，请通过 --wan-if 手动指定"
    validate_wan_if "${WAN_IF}" || die "识别到的出口网卡名异常: ${WAN_IF}"
}

detect_public_ip() {
    local ip=""
    local url
    for url in "https://api.ipify.org" "https://ifconfig.me/ip" "https://ip.sb" "https://ipv4.icanhazip.com"; do
        ip="$(curl -4 -fsS --max-time 4 "${url}" 2>/dev/null | tr -d '[:space:]' || true)"
        if [[ "${ip}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            echo "${ip}"
            return
        fi
    done
    if [[ -n "${WAN_IF}" ]]; then
        ip="$(ip -4 -o addr show dev "${WAN_IF}" scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1 || true)"
    fi
    echo "${ip:-<YOUR_VPS_IP>}"
}

detect_default_node_name() {
    local cc=""
    cc="$(curl -4 -fsS --max-time 3 "https://ipinfo.io/country" 2>/dev/null | tr -dc 'A-Za-z' || true)"
    if [[ -n "${cc}" && "${#cc}" -eq 2 ]]; then
        echo "${cc}-Yamabiko"
        return
    fi
    local host
    host="$(hostname -s 2>/dev/null | tr -dc 'A-Za-z0-9._-' || true)"
    echo "${host:-Yamabiko-Node}"
}

sanitize_name() {
    # 去除空白、换行与影响 URI/env 解析的特殊字符，保持中文/字母/数字可读性
    printf '%s' "$1" | tr -d '\r\n' | tr '[:space:]' '-' | tr -d '#?&/$`"'\''\\%|;<>'
}

sanitize_mesh_name() {
    # Mesh 节点名须符合 DNS 标签规则: 小写 [a-z0-9-]，1..63 字符，首尾非 '-'
    local raw="$1" out
    out="$(printf '%s' "${raw}" | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9-]+/-/g; s/^-+//; s/-+$//')"
    out="${out:0:63}"
    out="${out%-}"
    if [[ -z "${out}" ]]; then
        out="$(hostname -s 2>/dev/null | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9-]+/-/g; s/^-+//; s/-+$//')"
        out="${out:0:63}"
        out="${out%-}"
    fi
    echo "${out:-yamabiko-node}"
}

setup_mesh_dir() {
    local display_name="$1"
    [[ -n "${MESH_DIR}" ]] || return 0
    validate_abs_path "${MESH_DIR}" || die "无效 Mesh 目录路径: ${MESH_DIR}"
    local bin_help=""
    bin_help="$("${BIN_PATH}" -h 2>&1 || true)"
    if ! printf '%s' "${bin_help}" | grep -q -- '-mesh'; then
        die "当前 tsubasa-tun 二进制不支持 -mesh，请升级至 v313.05-yamabiko 或重新编译"
    fi
    install -d -m 0700 "${MESH_DIR}"
    local mesh_node_name
    mesh_node_name="$(sanitize_mesh_name "${display_name}")"

    if [[ "${MESH_NEW}" == "1" ]]; then
        if [[ -f "${MESH_DIR}/network" || -f "${MESH_DIR}/map" ]]; then
            die "Mesh 目录 ${MESH_DIR} 已初始化，拒绝重复执行 --mesh-new（如需重建请先备份并清空该目录）"
        fi
        local owner_key=""
        owner_key="$("${BIN_PATH}" mesh new "${MESH_DIR}" "${mesh_node_name}")" \
            || die "tsubasa-tun mesh new 初始化失败 (${MESH_DIR})"
        printf '\n'
        printf "${C_RED}======================================================================${C_RESET}\n"
        printf "${C_RED}${C_BOLD}  [重要备份] Mesh 网络已初始化！Owner 根密钥仅显示这一次且不落盘：${C_RESET}\n"
        printf "${C_RED}  %s${C_RESET}\n" "${owner_key}"
        printf "${C_RED}  请立即将其离线妥善保存！任何拥有此密钥的人均可接管整个 Mesh 网络。${C_RESET}\n"
        printf "${C_RED}======================================================================${C_RESET}\n\n"
        ok "Mesh 网络已初始化: 目录=${MESH_DIR}, 节点名=${mesh_node_name}"
    elif [[ -n "${MESH_JOIN}" ]]; then
        "${BIN_PATH}" mesh join "${MESH_DIR}" "${MESH_JOIN}" -name "${mesh_node_name}" \
            || die "tsubasa-tun mesh join 失败 (${MESH_DIR})"
        ok "Mesh 加入凭据已写入: 目录=${MESH_DIR}, 节点名=${mesh_node_name}"
    fi

    if [[ ! -f "${MESH_DIR}/network" ]]; then
        die "Mesh 目录 ${MESH_DIR} 尚未初始化（缺少 ${MESH_DIR}/network）；请同时传入 --mesh-new 或 --mesh-join <LINE>（或设置环境变量 TSUBASA_MESH_JOIN）"
    fi
}

read_env_var() {
    local key="$1"
    [[ -f "${ENV_FILE}" ]] || return 0
    grep -E "^${key}=" "${ENV_FILE}" 2>/dev/null | head -n1 | cut -d= -f2- || true
}

get_ram_mb() {
    awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 1024
}

get_swap_mb() {
    awk '/SwapTotal/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0
}

version_ge() {
    # version_ge "1.27.5" "1.27.3" -> 0 (true)
    printf '%s\n%s\n' "$2" "$1" | sort -V -C
}

detect_wire_protocol() {
    local bin="$1"
    [[ -x "${bin}" ]] || return 0
    local out
    if ! out="$("${bin}" -version 2>&1)"; then
        return 0
    fi
    if [[ "${out}" =~ wire[[:space:]]+protocol[[:space:]]+([0-9]+) ]]; then
        echo "${BASH_REMATCH[1]}"
    elif [[ "${out}" == *"tsubasa-tun"* ]]; then
        echo "1"
    fi
}

abort_protocol_upgrade() {
    local cur_ver="$1"
    local target_desc="$2"
    printf '\n' >&2
    printf "${C_RED}======================================================================${C_RESET}\n" >&2
    printf "${C_RED}${C_BOLD}  [安全拦截] 检测到跨代 Wire Protocol 升级 (v1 -> v2)，已中止操作！${C_RESET}\n" >&2
    printf "${C_RED}======================================================================${C_RESET}\n" >&2
    printf "${C_RED}  当前服务端 : %s${C_RESET}\n" "${cur_ver}" >&2
    printf "${C_RED}  目标版本   : %s (wire protocol 2)${C_RESET}\n" "${target_desc}" >&2
    printf '\n' >&2
    printf "${C_RED}  警告: Wire Protocol v2 与旧版 v1 客户端不兼容！${C_RESET}\n" >&2
    printf "${C_RED}  直接升级后，所有尚未升级到 v3.1.0+ (Wire v2) 的客户端将被立即断开且无法重连。${C_RESET}\n" >&2
    printf '\n' >&2
    printf "  如确认已准备好同步升级客户端并执行跨代升级，请显式附加 ${C_BOLD}--allow-protocol-upgrade${C_RESET} 重新运行:\n" >&2
    printf "    ${C_CYAN}sudo bash %s --upgrade --allow-protocol-upgrade${C_RESET}\n" "$0" >&2
    printf "${C_RED}======================================================================${C_RESET}\n\n" >&2
    exit 1
}

check_protocol_upgrade_guardrail() {
    local stage="$1"
    local candidate_bin="${2:-}"
    [[ -x "${BIN_PATH}" ]] || return 0

    local cur_proto cur_ver target_proto="" target_desc=""
    cur_proto="$(detect_wire_protocol "${BIN_PATH}")"
    cur_ver="$("${BIN_PATH}" -version 2>&1 || echo "${BIN_PATH}")"

    if [[ "${stage}" == "pre" ]]; then
        if [[ -n "${PREBUILT_BIN}" ]]; then
            target_proto="$(detect_wire_protocol "${PREBUILT_BIN}")"
            target_desc="$("${PREBUILT_BIN}" -version 2>&1 || echo "${PREBUILT_BIN}")"
        else
            target_desc="${TSUBASA_REF} / ${BUILD_VERSION}"
            if [[ "${TSUBASA_REF}" =~ ^v?30[0-9] || "${TSUBASA_REF}" =~ ^v?[12]\. ]]; then
                target_proto="1"
            else
                target_proto="2"
            fi
        fi
    else
        [[ -n "${candidate_bin}" && -x "${candidate_bin}" ]] || return 0
        target_proto="$(detect_wire_protocol "${candidate_bin}")"
        target_desc="$("${candidate_bin}" -version 2>&1 || echo "${candidate_bin}")"
    fi

    if [[ "${cur_proto}" == "1" && "${target_proto}" == "2" ]]; then
        if [[ "${ALLOW_PROTOCOL_UPGRADE}" != "1" ]]; then
            abort_protocol_upgrade "${cur_ver}" "${target_desc}"
        fi
        if [[ "${stage}" == "pre" ]]; then
            warn "已传入 --allow-protocol-upgrade，允许从 Wire Protocol v1 跨代升级至 v2（旧版 v1 客户端将断开，需同步升级至 v3.1.0+）"
        fi
    fi
}

extract_control_sock() {
    local flags="${1:-}"
    local sock=""
    if [[ -n "${flags}" ]]; then
        sock="$(printf '%s' "${flags}" | sed -nE 's/.*-control[[:space:]]+unix:([^[:space:]]+).*/\1/p')"
    fi
    echo "${sock:-${CONTROL_SOCK}}"
}

compute_gateway_nft_tables() {
    local tun_addr="$1"
    [[ -n "${tun_addr}" ]] || return 0
    if command -v python3 >/dev/null 2>&1; then
        python3 - "${tun_addr}" <<'PY'
import ipaddress, sys
for part in sys.argv[1].split(","):
    part = part.strip()
    if not part:
        continue
    try:
        net = ipaddress.ip_network(part, strict=False)
    except ValueError:
        continue
    fam = "ip6" if net.version == 6 else "ip"
    tbl = "tsubasa_gw_" + net.with_prefixlen.replace(".", "_").replace("/", "_").replace(":", "_")
    print(f"{fam} {tbl}")
PY
    else
        local part a b c d prefix tbl
        local -a _parts
        IFS=',' read -r -a _parts <<< "${tun_addr}"
        for part in "${_parts[@]}"; do
            part="${part// /}"
            if [[ "${part}" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)/([0-9]+)$ ]]; then
                a="${BASH_REMATCH[1]}"; b="${BASH_REMATCH[2]}"; c="${BASH_REMATCH[3]}"; d="${BASH_REMATCH[4]}"; prefix="${BASH_REMATCH[5]}"
                if (( prefix == 24 )); then d=0
                elif (( prefix == 16 )); then c=0; d=0
                elif (( prefix == 8 )); then b=0; c=0; d=0
                fi
                tbl="tsubasa_gw_${a}_${b}_${c}_${d}_${prefix}"
                echo "ip ${tbl}"
            fi
        done
    fi
}

write_env_file_atomic() {
    install -d -m 0700 "${CONF_DIR}"
    local tmp_env
    tmp_env="$(umask 077 && mktemp "${CONF_DIR}/.tun.env.XXXXXX")"
    chmod 0600 "${tmp_env}"
    cat > "${tmp_env}"
    mv -f "${tmp_env}" "${ENV_FILE}"
    chmod 0600 "${ENV_FILE}"
}

write_tun_service() {
    local -a args=("$@")
    local tok exec_args="" protect_home="1"
    for tok in "${args[@]}"; do
        validate_exec_token "${tok}" || die "拒绝写入不安全的 systemd 启动参数: ${tok}"
        if [[ "${tok}" == /root || "${tok}" == /root/* || "${tok}" == /home || "${tok}" == /home/* ]]; then
            protect_home="0"
        fi
        exec_args="${exec_args} ${tok}"
    done
    [[ -n "${exec_args}" ]] || die "systemd 启动参数为空"

    local protect_home_line=""
    if [[ "${protect_home}" == "1" ]]; then
        protect_home_line=$'ProtectHome=yes\n'
    fi

    cat > "${TUN_SERVICE}" <<EOF
[Unit]
Description=Tsubasa TUN VPN Server
After=network-online.target
Wants=network-online.target

[Service]
Type=exec
RuntimeDirectory=tsubasa
RuntimeDirectoryMode=0750
EnvironmentFile=${ENV_FILE}
ExecStart=${BIN_PATH}${exec_args}
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=5s
KillSignal=SIGTERM
TimeoutStopSec=20s
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_DAC_READ_SEARCH
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_DAC_READ_SEARCH
DeviceAllow=/dev/net/tun rw
NoNewPrivileges=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
LockPersonality=yes
${protect_home_line}
[Install]
WantedBy=multi-user.target
EOF
    chmod 0644 "${TUN_SERVICE}"
}

install_upstream_docs() {
    local src_dir="${1:-}"
    install -d -m 0755 "${DOC_DIR}"
    if [[ -n "${src_dir}" && -f "${src_dir}/LICENSE" ]]; then
        install -m 0644 "${src_dir}/LICENSE" "${DOC_DIR}/LICENSE"
    fi
    if [[ -n "${src_dir}" && -f "${src_dir}/NOTICE" ]]; then
        install -m 0644 "${src_dir}/NOTICE" "${DOC_DIR}/NOTICE"
    elif [[ ! -f "${DOC_DIR}/NOTICE" ]]; then
        cat > "${DOC_DIR}/NOTICE" <<'EOF'
Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)
License: PolyForm Noncommercial License 1.0.0 (https://polyformproject.org/licenses/noncommercial/1.0.0)
EOF
        chmod 0644 "${DOC_DIR}/NOTICE"
    fi
}

# ---------- 1. 安装基础依赖 ----------
install_deps() {
    local need_certbot="$1"
    local pkgs=(git curl nftables iproute2 ca-certificates python3 openssl)
    if [[ "${need_certbot}" == "1" ]]; then
        pkgs+=(certbot)
    fi

    if command -v apt-get >/dev/null 2>&1; then
        info "安装基础依赖 (apt)..."
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq "${pkgs[@]}" >/dev/null
    elif command -v dnf >/dev/null 2>&1; then
        info "安装基础依赖 (dnf)..."
        dnf install -y -q "${pkgs[@]}" >/dev/null
    elif command -v yum >/dev/null 2>&1; then
        info "安装基础依赖 (yum)..."
        yum install -y -q "${pkgs[@]}" >/dev/null
    else
        warn "未识别包管理器 (非 apt/dnf/yum)，请确保已安装: ${pkgs[*]}"
    fi

    for cmd in curl nft ip python3 openssl; do
        command -v "${cmd}" >/dev/null 2>&1 || die "缺少必需命令: ${cmd}"
    done
}

# ---------- 2. 安装/校验 Go 工具链 (强制校验 go.dev/dl/?mode=json SHA-256) ----------
ensure_go() {
    local min_ver="$1"
    export PATH="/usr/local/go/bin:${PATH}"

    if command -v go >/dev/null 2>&1; then
        local cur
        cur="$(go version | awk '{print $3}' | sed 's/^go//')"
        if [[ -n "${cur}" ]] && version_ge "${cur}" "${min_ver}"; then
            ok "检测到已安装 Go ${cur} (满足 >= ${min_ver})"
            return
        fi
        info "当前 Go 版本 (${cur:-unknown}) 低于源码要求 (${min_ver})，将自动更新..."
    fi

    ensure_work_tmp_dir
    local arch dl_url dl_json_file dl_meta_file dl_meta go_ver filename expected_sha tgz_url tmp_tgz actual_sha
    arch="$(detect_arch)"
    dl_json_file="${WORK_TMP_DIR}/go-dl.json"
    dl_meta_file="${WORK_TMP_DIR}/go-dl.meta"

    info "从 go.dev/dl/?mode=json 查询 Go 工具链版本与 SHA-256 校验和 (${arch}, >= ${min_ver})..."
    dl_meta=""
    for dl_url in "https://go.dev/dl/?mode=json" "https://go.dev/dl/?mode=json&include=all"; do
        rm -f "${dl_json_file}" "${dl_meta_file}"
        if ! curl -fsSL --retry 3 --retry-delay 2 --max-time 20 "${dl_url}" -o "${dl_json_file}" 2>/dev/null; then
            continue
        fi
        if python3 - "${dl_json_file}" "${min_ver}" "${arch}" "${dl_meta_file}" <<'PY' 2>/dev/null
import json, re, sys

json_path, min_ver_str, arch, out_path = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]

def parse_ver(v):
    v = v.lstrip("go")
    m = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?$", v)
    return tuple(int(x or 0) for x in m.groups()) if m else None

min_tuple = parse_ver(min_ver_str)
if min_tuple is None:
    sys.exit(2)

with open(json_path, "r", encoding="utf-8") as fp:
    releases = json.load(fp)

candidates = []
for rel in releases:
    if not rel.get("stable"):
        continue
    ver = rel.get("version", "")
    vt = parse_ver(ver)
    if vt is None or vt < min_tuple:
        continue
    for f in rel.get("files", []):
        if f.get("os") == "linux" and f.get("arch") == arch and f.get("kind") == "archive":
            fn = f.get("filename", "")
            sha = (f.get("sha256") or "").lower()
            if re.fullmatch(r"go\d+\.\d+(?:\.\d+)?\.linux-(?:amd64|arm64)\.tar\.gz", fn) and re.fullmatch(r"[0-9a-f]{64}", sha):
                candidates.append((vt, ver, fn, sha))

if not candidates:
    sys.exit(1)
candidates.sort(key=lambda x: x[0], reverse=True)
_, ver, fn, sha = candidates[0]
with open(out_path, "w", encoding="utf-8") as out:
    out.write(f"{ver}\t{fn}\t{sha}\n")
PY
        then
            if [[ -s "${dl_meta_file}" ]]; then
                IFS= read -r dl_meta < "${dl_meta_file}" || true
                break
            fi
        fi
    done
    rm -f "${dl_json_file}" "${dl_meta_file}"

    [[ -n "${dl_meta}" ]] || die "无法从 go.dev/dl/?mode=json 获取满足 >= ${min_ver} (${arch}) 的官方 Go 工具链 SHA-256，已拒绝未校验下载"

    IFS=$'\t' read -r go_ver filename expected_sha <<< "${dl_meta}"
    if ! match_strict "${filename}" '^go[0-9]+\.[0-9]+(\.[0-9]+)?\.linux-(amd64|arm64)\.tar\.gz$' \
       || ! match_strict "${expected_sha}" '^[0-9a-f]{64}$'; then
        die "go.dev/dl/?mode=json 返回的元数据格式异常，已中止安装"
    fi

    tgz_url="https://go.dev/dl/${filename}"
    tmp_tgz="${WORK_TMP_DIR}/${filename}"
    info "下载官方 Go 工具链: ${go_ver} (${arch})..."
    curl -fSL --retry 3 --retry-delay 2 "${tgz_url}" -o "${tmp_tgz}"

    actual_sha="$(python3 -c 'import hashlib, sys; h = hashlib.sha256(); f = open(sys.argv[1], "rb"); [h.update(c) for c in iter(lambda: f.read(1 << 20), b"")]; f.close(); print(h.hexdigest())' "${tmp_tgz}")"
    if [[ "${actual_sha}" != "${expected_sha}" ]]; then
        rm -f "${tmp_tgz}"
        die "Go 工具链 SHA-256 校验失败！期望: ${expected_sha}，实际: ${actual_sha}"
    fi
    ok "Go 工具链 SHA-256 校验通过: ${actual_sha}"

    rm -rf /usr/local/go
    tar -C /usr/local -xzf "${tmp_tgz}"
    rm -f "${tmp_tgz}"
    export PATH="/usr/local/go/bin:${PATH}"
    ok "Go 安装完成: $(go version)"
}

# ---------- 3. 拉取源码、校验 Commit SHA、打 Yamabiko 兼容补丁并编译 ----------
build_or_install_binary() {
    if [[ -n "${PREBUILT_BIN}" ]]; then
        info "使用本地预编译二进制: ${PREBUILT_BIN}"
        if [[ "${ACTION}" == "upgrade" ]]; then
            check_protocol_upgrade_guardrail "post" "${PREBUILT_BIN}"
        fi
        if [[ -e "${BIN_PATH}" && "${PREBUILT_BIN}" -ef "${BIN_PATH}" ]]; then
            info "预编译二进制已在目标路径 (${BIN_PATH})，跳过覆盖安装"
            chmod 0755 "${BIN_PATH}"
        else
            if [[ -f "${BIN_PATH}" ]]; then
                cp -a "${BIN_PATH}" "${BIN_PATH}.bak"
            fi
            install -m 0755 "${PREBUILT_BIN}" "${BIN_PATH}"
        fi
        install_upstream_docs "$(dirname "${PREBUILT_BIN}")"
        ok "已安装二进制: $("${BIN_PATH}" -version 2>&1 || echo "${BIN_PATH}")"
        return
    fi

    command -v git >/dev/null 2>&1 || die "缺少 git，无法拉取源码"
    ensure_work_tmp_dir
    BUILD_TMP_DIR="${WORK_TMP_DIR}/build"
    mkdir -p -m 0700 "${BUILD_TMP_DIR}"

    local actual_commit expected_commit
    expected_commit="$(printf '%s' "${TSUBASA_COMMIT}" | tr '[:upper:]' '[:lower:]')"
    if [[ "${REF_EXPLICIT}" == "1" ]]; then
        info "拉取 tsubasa 源码 (${TSUBASA_REF} @ ${expected_commit:0:7})..."
        git clone --depth 1 --branch "${TSUBASA_REF}" "${TSUBASA_REPO}" "${BUILD_TMP_DIR}/src"
    else
        info "拉取 tsubasa 源码 (${TSUBASA_REF} @ ${expected_commit:0:7})..."
        git init -q "${BUILD_TMP_DIR}/src"
        git -C "${BUILD_TMP_DIR}/src" remote add origin "${TSUBASA_REPO}"
        if ! git -C "${BUILD_TMP_DIR}/src" fetch --depth 1 origin "${expected_commit}" 2>/dev/null; then
            git -C "${BUILD_TMP_DIR}/src" fetch --depth 1 origin "${TSUBASA_REF}"
        fi
        git -C "${BUILD_TMP_DIR}/src" checkout -q --detach FETCH_HEAD
    fi

    actual_commit="$(git -C "${BUILD_TMP_DIR}/src" rev-parse HEAD 2>/dev/null | tr '[:upper:]' '[:lower:]')"
    if [[ ! "${actual_commit}" =~ ^[0-9a-f]{40}$ || "${actual_commit}" != "${expected_commit}" ]]; then
        die "上游仓库 ${TSUBASA_REF} 提交哈希校验失败！期望: ${expected_commit}，实际: ${actual_commit:-unknown}"
    fi
    ok "已验证上游 ${TSUBASA_REF} 提交 SHA: ${actual_commit}"

    local req_go
    req_go="$(awk '/^go[[:space:]]+[0-9]/ {print $2; exit}' "${BUILD_TMP_DIR}/src/go.mod" || echo "1.27.5")"
    if ! version_ge "${req_go}" "1.27.5"; then
        req_go="1.27.5"
    fi
    ensure_go "${req_go}"

    info "应用 Yamabiko ${BUILD_VERSION} 兼容层（TCP 同端口自动识别 look=tls / TCP-TLS / 限流 HTTPS 伪装 + Chrome 159 TLS 1.3 流拟态 + QUIC/DTLS 非 Cap312 兼容 + DisablePQ/Without + 三栈 -faketcp-listen + 防上游 -update 覆盖保护，协议栈 100% 原版 v314.03）..."
    python3 - "${BUILD_TMP_DIR}/src" <<'PY'
import sys
from pathlib import Path

root = Path(sys.argv[1])

def write_file(rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding='utf-8')

def patch(rel, replacements):
    p = root / rel
    s = p.read_text(encoding='utf-8')
    for old, new in replacements:
        assert old in s, f'missing anchor in {rel}: {old[:60]!r}'
        s = s.replace(old, new, 1)
    p.write_text(s, encoding='utf-8')

write_file('streamconn/streamconn.go', r'''// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package streamconn carries tsubasa's datagrams over a reliable byte stream
// (TCP, optionally wrapped in TLS) by length-delimiting them. It is the
// foundation of the TCP/TLS fallback transport: when a path does not carry UDP,
// or carries it badly (and raw Fake-TCP sockets are unavailable, e.g. iOS
// NEPacketTunnelProvider / non-root Android VpnService), the same sealed frames
// ride a stream instead.
package streamconn

import (
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// maxMsg is the largest message the 2-byte length prefix can describe.
const maxMsg = 0xFFFF

// Conn turns a stream into a message conn: each WriteMsg emits one
// length-prefixed message and each ReadMsg returns exactly one. A single reader
// and concurrent writers may run safely (reads use rmu, writes use wmu); it is
// not safe to have two concurrent readers.
type Conn struct {
	c            net.Conn
	max          int
	rmu          sync.Mutex
	hdr          [2]byte
	wmu          sync.Mutex
	wbuf         []byte
	writeTimeout time.Duration
}

// New wraps c. max bounds an acceptable message length (clamped to [1,65535]);
// a peer claiming more is rejected rather than allocated.
func New(c net.Conn, max int) *Conn {
	if max <= 0 || max > maxMsg {
		max = maxMsg
	}
	return &Conn{c: c, max: max}
}

// ReadMsg reads one whole message into buf and returns its length. If buf is too
// small the message is drained (so the stream stays framed) and an error is
// returned. Read errors (including the underlying conn's deadline) propagate.
func (s *Conn) ReadMsg(buf []byte) (int, error) {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	if _, err := io.ReadFull(s.c, s.hdr[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(s.hdr[:]))
	if n > s.max {
		return 0, fmt.Errorf("streamconn: message %d exceeds max %d", n, s.max)
	}
	if n > len(buf) {
		// Keep the stream aligned for the next ReadMsg, then report the error.
		if _, err := io.CopyN(io.Discard, s.c, int64(n)); err != nil {
			return 0, err
		}
		return 0, fmt.Errorf("streamconn: buffer %d too small for message %d", len(buf), n)
	}
	if _, err := io.ReadFull(s.c, buf[:n]); err != nil {
		return 0, err
	}
	return n, nil
}

// WriteMsg writes one length-prefixed message in a single underlying Write (so
// the header and body never split into separate segments).
func (s *Conn) WriteMsg(p []byte) error {
	if len(p) > s.max {
		return fmt.Errorf("streamconn: message %d exceeds max %d", len(p), s.max)
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.writeTimeout > 0 {
		if err := s.c.SetWriteDeadline(time.Now().Add(s.writeTimeout)); err != nil {
			return err
		}
	}
	need := 2 + len(p)
	if cap(s.wbuf) < need {
		s.wbuf = make([]byte, need)
	}
	b := s.wbuf[:need]
	binary.BigEndian.PutUint16(b, uint16(len(p)))
	copy(b[2:], p)
	for len(b) > 0 {
		n, err := s.c.Write(b)
		if n > 0 {
			b = b[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func (s *Conn) SetReadDeadline(t time.Time) error  { return s.c.SetReadDeadline(t) }
func (s *Conn) SetWriteDeadline(t time.Time) error { return s.c.SetWriteDeadline(t) }

// SetWriteTimeout configures a per-WriteMsg deadline refreshed atomically under
// wmu before every write, preventing one writer's deadline from expiring and
// killing another concurrent writer (such as stream keepalives). A non-positive
// duration disables it and clears any existing write deadline.
func (s *Conn) SetWriteTimeout(d time.Duration) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.writeTimeout = d
	if d <= 0 {
		return s.c.SetWriteDeadline(time.Time{})
	}
	return nil
}
func (s *Conn) RemoteAddr() net.Addr               { return s.c.RemoteAddr() }
func (s *Conn) LocalAddr() net.Addr                { return s.c.LocalAddr() }
func (s *Conn) Close() error                       { return s.c.Close() }

// ClientTLSConfig builds a client TLS config presenting sni as the server name.
// insecure skips certificate verification (for a self-signed fallback server);
// with a host name of the server's own and a valid certificate, leave it off.
func ClientTLSConfig(sni string, insecure bool) *tls.Config {
	return &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: insecure, //nolint:gosec // opt-in for self-signed fallback
		MinVersion:         tls.VersionTLS12,
	}
}

// ServerTLSConfig builds a server TLS config from a PEM cert/key pair.
func ServerTLSConfig(certPEM, keyPEM []byte) (*tls.Config, error) {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}, nil
}

// ServerTLSConfigFiles builds a server TLS config from cert/key file paths that
// automatically hot-reloads whenever the certificate file's mtime changes (e.g.
// when Certbot / acme.sh renews a Let's Encrypt certificate).
func ServerTLSConfigFiles(certFile, keyFile string) (*tls.Config, error) {
	initial, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	var initMod time.Time
	if fi, serr := os.Stat(certFile); serr == nil {
		initMod = fi.ModTime()
	}
	var (
		mu       sync.RWMutex
		cur      = &initial
		lastMod  = initMod
		lastStat = time.Now()
	)
	getCert := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.RLock()
		c := cur
		stale := time.Since(lastStat) >= time.Minute
		mu.RUnlock()
		if !stale {
			return c, nil
		}
		mu.Lock()
		defer mu.Unlock()
		if time.Since(lastStat) < time.Minute {
			return cur, nil
		}
		lastStat = time.Now()
		fi, err := os.Stat(certFile)
		if err == nil && !fi.ModTime().Equal(lastMod) {
			if fresh, lerr := tls.LoadX509KeyPair(certFile, keyFile); lerr == nil {
				cur = &fresh
				lastMod = fi.ModTime()
			}
		}
		return cur, nil
	}
	return &tls.Config{
		GetCertificate: getCert,
		MinVersion:     tls.VersionTLS12,
		NextProtos:     []string{"http/1.1"},
	}, nil
}
''')

write_file('relay/masquerade.go', r'''// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sync"
	"time"
)

const (
	masqueradeMaxConcurrent  = 64
	masqueradeConnTimeout    = 30 * time.Second
	masqueradeReadTimeout    = 10 * time.Second
	masqueradeWriteTimeout   = 15 * time.Second
	masqueradeIdleTimeout    = 10 * time.Second
	masqueradeMaxHeaderBytes = 8 << 10
	masqueradeMaxReqBody     = 64 << 10
)

var (
	masqSemMu     sync.RWMutex
	masqueradeSem = make(chan struct{}, masqueradeMaxConcurrent)
)

func acquireMasqueradeSlot() (func(), bool) {
	masqSemMu.RLock()
	sem := masqueradeSem
	masqSemMu.RUnlock()
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, true
	default:
		return nil, false
	}
}

// prefixConn replays pre-read bytes before reading from the underlying net.Conn,
// clamps deadlines to hardDeadline so http.Server cannot extend a probe beyond
// the connection budget, and signals done when closed so a single-connection
// HTTP server exits cleanly.
type prefixConn struct {
	net.Conn
	pre          []byte
	done         chan struct{}
	once         sync.Once
	hardDeadline time.Time
}

func (c *prefixConn) clamp(t time.Time) time.Time {
	if c.hardDeadline.IsZero() {
		return t
	}
	if t.IsZero() || t.After(c.hardDeadline) {
		return c.hardDeadline
	}
	return t
}

func (c *prefixConn) SetDeadline(t time.Time) error      { return c.Conn.SetDeadline(c.clamp(t)) }
func (c *prefixConn) SetReadDeadline(t time.Time) error  { return c.Conn.SetReadDeadline(c.clamp(t)) }
func (c *prefixConn) SetWriteDeadline(t time.Time) error { return c.Conn.SetWriteDeadline(c.clamp(t)) }

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.pre) > 0 {
		n := copy(p, c.pre)
		c.pre = c.pre[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *prefixConn) Close() error {
	c.once.Do(func() {
		if c.done != nil {
			close(c.done)
		}
	})
	return c.Conn.Close()
}

// singleConnListener yields one net.Conn to http.Server.Serve and then blocks
// until that connection closes (or ctx cancels), so Serve stays alive for the
// full lifetime of the proxied HTTP/1.1 connection.
type singleConnListener struct {
	mu   sync.Mutex
	conn net.Conn
	done <-chan struct{}
	ctx  context.Context
	addr net.Addr
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	c := l.conn
	l.conn = nil
	l.mu.Unlock()
	if c != nil {
		return c, nil
	}
	select {
	case <-l.done:
	case <-l.ctx.Done():
	}
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error   { return nil }
func (l *singleConnListener) Addr() net.Addr { return l.addr }

var (
	masqCacheMu sync.Mutex
	masqProxies = make(map[string]*httputil.ReverseProxy)
)

func getMasqueradeProxy(rawURL string) *httputil.ReverseProxy {
	masqCacheMu.Lock()
	defer masqCacheMu.Unlock()
	if p, ok := masqProxies[rawURL]; ok {
		return p
	}
	target, err := url.Parse(rawURL)
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" {
		return nil
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = target.Host
		},
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 15 * time.Second}).DialContext,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 8 * time.Second,
			MaxConnsPerHost:       masqueradeMaxConcurrent,
			MaxIdleConns:          16,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       15 * time.Second,
		},
		ErrorLog: log.New(io.Discard, "", 0),
	}
	masqProxies[rawURL] = rp
	return rp
}

// serveMasquerade hands a non-tsubasa TCP/TLS connection (with its already-read
// prefix bytes) to a bounded HTTP/1.1 reverse proxy targeting s.cfg.TCPMasquerade.
// Concurrency and connection lifetimes are strictly capped so unauthenticated
// probes cannot abuse outbound bandwidth or exhaust file descriptors.
func (s *StreamServer) serveMasquerade(ctx context.Context, conn net.Conn, pre []byte) {
	proxy := getMasqueradeProxy(s.cfg.TCPMasquerade)
	if proxy == nil {
		return
	}
	release, ok := acquireMasqueradeSlot()
	if !ok {
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(conn, "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		_ = conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		var discard [4096]byte
		_, _ = conn.Read(discard[:])
		_ = conn.Close()
		return
	}
	defer release()

	masqCtx, cancel := context.WithTimeout(ctx, masqueradeConnTimeout)
	defer cancel()

	hardDeadline := time.Now().Add(masqueradeConnTimeout)
	done := make(chan struct{})
	pc := &prefixConn{Conn: conn, pre: pre, done: done, hardDeadline: hardDeadline}
	_ = pc.SetDeadline(hardDeadline)
	stopClose := context.AfterFunc(masqCtx, func() { _ = pc.Close() })
	defer stopClose()

	ln := &singleConnListener{conn: pc, done: done, ctx: masqCtx, addr: conn.LocalAddr()}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, masqueradeMaxReqBody)
		proxy.ServeHTTP(w, r)
	})
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: masqueradeReadTimeout,
		ReadTimeout:       masqueradeReadTimeout,
		WriteTimeout:      masqueradeWriteTimeout,
		IdleTimeout:       masqueradeIdleTimeout,
		MaxHeaderBytes:    masqueradeMaxHeaderBytes,
		BaseContext:       func(net.Listener) context.Context { return masqCtx },
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	srv.SetKeepAlivesEnabled(false)
	defer func() {
		_ = pc.Close()
		_ = srv.Close()
	}()
	_ = srv.Serve(ln)
}
''')

write_file('relay/stream.go', r'''// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/mimic"
	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/sizing"
	"github.com/AFK-in-RL/tsubasa/streamconn"
)

var _ Transport = (*StreamClient)(nil)

const (
	streamHandshakeTimeout   = 10 * time.Second
	streamReconnectMin       = 200 * time.Millisecond
	streamReconnectMax       = 5 * time.Second
	streamBeat               = 5 * time.Second
	streamPulseTick          = 50 * time.Millisecond
	maxStreamHandshakePieces = 32
)

func streamRemoteUDPAddr(addr net.Addr) *net.UDPAddr {
	switch a := addr.(type) {
	case *net.UDPAddr:
		return a
	case *net.TCPAddr:
		return &net.UDPAddr{IP: a.IP, Port: a.Port, Zone: a.Zone}
	default:
		return &net.UDPAddr{}
	}
}

type namedRunError struct {
	name string
	err  error
}

// lookTLS reports whether a stream of this configuration opens as a browser's
// TLS 1.3 handshake over raw TCP.
func (c Config) lookTLS() bool { return c.Look != "" }

// streamPulse is one stream session's keepalive and silence detector.
type streamPulse struct {
	l      *link.Link
	client bool
	lastRX atomic.Int64 // unix nanoseconds of the latest authenticated message
	silent atomic.Bool
	say    chan struct{} // something to send now
	out    chan [][]byte // serialized outgoing control/PQ frames
	asked  atomic.Bool   // the client asked whether the stream is there
	doubts atomic.Bool   // the hub asks whether it is there (doubt)
	wg     sync.WaitGroup
}

func startStreamPulse(beat time.Duration, client bool, done <-chan struct{}, l *link.Link, sc *streamconn.Conn, kill func()) *streamPulse {
	if beat <= 0 {
		beat = streamBeat
	}
	out := make(chan [][]byte, 16)
	p := &streamPulse{l: l, client: client, say: make(chan struct{}, 1), out: out}
	began := time.Now()
	p.lastRX.Store(began.UnixNano())
	p.wg.Add(2)
	go func() {
		defer p.wg.Done()
		for {
			select {
			case <-done:
				return
			case ws := <-out:
				for _, w := range ws {
					if sc.WriteMsg(w) != nil {
						_ = sc.Close()
						return
					}
				}
			}
		}
	}()
	go func() {
		defer p.wg.Done()
		keep := jittered(beat)
		promise := time.Duration(float64(beat) * (1 + jitterSpread))
		minRetry := min(250*time.Millisecond, max(beat/4, streamPulseTick))
		var (
			asking     bool
			firstAsk   time.Time
			nextAsk    time.Time
			retryWait  time.Duration
			askedCount int
		)
		t := time.NewTimer(streamPulseTick)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-p.say:
			case <-t.C:
			}
			now := time.Now()
			heardAt := p.heardAt()
			if asking && heardAt.After(firstAsk) {
				asking = false
				askedCount = 0
			}
			sent := l.SentAt()
			if sent.IsZero() {
				sent = began
			}
			ws := l.Tell()
			if asking {
				if askedCount >= 3 && now.Sub(firstAsk) >= 2*beat {
					p.silent.Store(true)
					kill()
					return
				}
				if !now.Before(nextAsk) {
					ws = append(ws, l.Ask()...)
					askedCount++
					retryWait = min(retryWait*2, beat)
					nextAsk = now.Add(retryWait)
				}
			} else {
				heard := now.Sub(heardAt)
				askNow := false
				switch {
				case client && now.Sub(sent) >= keep:
					keep = jittered(beat)
					askNow = true
				case p.asked.Swap(false):
					askNow = true
				case !client && heard >= promise+l.AnswerTime():
					askNow = true
				case p.doubts.Swap(false) && heard >= l.AnswerTime():
					askNow = true
				}
				if askNow {
					ws = append(ws, l.Ask()...)
					asking = true
					firstAsk = now
					askedCount = 1
					retryWait = min(max(l.AnswerTime(), minRetry), beat)
					nextAsk = now.Add(retryWait)
				}
			}
			if len(ws) > 0 {
				select {
				case out <- ws:
				default:
				}
			}
			next := pathAckInterval
			switch {
			case asking:
				next = min(next, max(time.Until(nextAsk), streamPulseTick))
			case l.Due():
				next = streamPulseTick
			case client:
				next = min(next, max(keep-now.Sub(sent), streamPulseTick))
			}
			t.Reset(next)
		}
	}()
	return p
}

func (p *streamPulse) heardAt() time.Time { return time.Unix(0, p.lastRX.Load()) }
func (p *streamPulse) gone() bool         { return p.silent.Load() }

func (p *streamPulse) doubt() {
	p.doubts.Store(true)
	p.tell()
}

func (p *streamPulse) heard(evs []link.Event) {
	p.lastRX.Store(time.Now().UnixNano())
	for _, ev := range evs {
		switch ev.Type {
		case link.EventKeepalive:
			if !p.client {
				p.asked.Store(true)
				p.tell()
			}
		case link.EventAnswer:
			p.tell()
		}
	}
}

func (p *streamPulse) send(done <-chan struct{}, ws [][]byte) {
	if len(ws) == 0 {
		return
	}
	select {
	case p.out <- ws:
	case <-done:
	}
}

func (p *streamPulse) tell() {
	select {
	case p.say <- struct{}{}:
	default:
	}
}

func (p *streamPulse) wait() { p.wg.Wait() }

// StreamServer terminates stream-carried tsubasa sessions (TCP/TLS, raw-TCP
// Chrome 159 TLS 1.3 mimicry, or simultaneous auto-detection of both when
// Config.StreamTLS is set on a raw TCP listener) for mobile/non-root fallback.
type StreamServer struct {
	ln          net.Listener
	keys        *keyring
	splices     chan struct{}
	siteAddr    atomic.Pointer[string]
	newUpstream func(context.Context, uint32) (upConn, error)
	cfg         Config
	hub         *tunHub
	beat        time.Duration

	connMu sync.Mutex
	conns  map[*countConn]*serverKey
}

// NewStreamServer is a proxy-mode stream server: each session's payloads are
// forwarded to the upstream UDP service.
func NewStreamServer(ln net.Listener, upstream *net.UDPAddr, cfg Config) *StreamServer {
	s := &StreamServer{ln: ln, keys: newKeyring(cfg), cfg: cfg, splices: make(chan struct{}, lookSpliceMax)}
	if cfg.Users != nil {
		cfg.Users.add(s)
	}
	s.newUpstream = func(context.Context, uint32) (upConn, error) {
		c, err := net.DialUDP("udp", nil, upstream)
		if err != nil {
			return nil, err
		}
		setUDPBuffers(c)
		return &udpUpstream{c: c}, nil
	}
	return s
}

// Run accepts connections until ctx is cancelled (which closes the listener).
func (s *StreamServer) Run(ctx context.Context) error {
	if s.ln == nil {
		return errors.New("relay: stream listener is required")
	}
	if err := s.cfg.Validate(); err != nil {
		return err
	}
	runCtx, cancel := context.WithCancel(ctx)
	var handlers sync.WaitGroup
	defer func() {
		cancel()
		handlers.Wait()
	}()
	stopCancel := context.AfterFunc(runCtx, func() { _ = s.ln.Close() })
	defer stopCancel()
	if (s.cfg.lookTLS() || s.cfg.StreamTLS != nil) && s.cfg.LookTarget != "" {
		handlers.Add(1)
		go func() {
			defer handlers.Done()
			s.watchSite(runCtx)
		}()
	}
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if runCtx.Err() != nil {
				return nil
			}
			return err
		}
		handlers.Add(1)
		go func(conn net.Conn) {
			defer handlers.Done()
			s.serve(runCtx, conn)
		}(conn)
	}
}

func (s *StreamServer) serve(ctx context.Context, raw net.Conn) {
	cc := &countConn{Conn: raw}
	var conn net.Conn = cc
	defer func() { _ = cc.Close() }()
	stopCancel := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stopCancel()
	if err := cc.SetDeadline(time.Now().Add(streamHandshakeTimeout)); err != nil {
		return
	}
	var (
		sc   *streamconn.Conn
		sess *crypto.Session
		key  *serverKey
	)
	buf := make([]byte, maxDatagram)
	switch {
	case s.cfg.StreamTLS != nil:
		tc, se, k, seen, action := s.acceptLookAuto(cc)
		switch action {
		case lookAutoAccepted:
			sc, sess, key = streamconn.New(tc, maxDatagram), se, k
		case lookAutoDrop:
			return
		case lookAutoFallbackTLS:
			if len(seen) == 0 {
				return
			}
			pconn := &prefixConn{Conn: cc, pre: seen}
			tlsConn := tls.Server(pconn, s.cfg.StreamTLS)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				return
			}
			conn = tlsConn
		}
	case s.cfg.lookTLS():
		tc, se, k, ok := s.acceptLook(cc)
		if !ok {
			return
		}
		sc, sess, key = streamconn.New(tc, maxDatagram), se, k
	}
	if sc == nil {
		sc = streamconn.New(conn, maxDatagram)
		// Handshake with optional HTTP reverse-proxy masquerade for non-tsubasa probes.
		var hdr [2]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(hdr[:]))
		if msgLen < 72 || msgLen > 1024 {
			if s.cfg.TCPMasquerade != "" {
				s.serveMasquerade(ctx, conn, hdr[:])
			}
			return
		}
		if _, err := io.ReadFull(conn, buf[:msgLen]); err != nil {
			return
		}
		remoteUDP := streamRemoteUDPAddr(conn.RemoteAddr())
		resp, se, k, err := s.keys.accept(s.cfg, buf[:msgLen], -1, remoteUDP)
		if errors.Is(err, crypto.ErrMore) {
			only := -1
			if k != nil {
				only = k.at
			}
			for _, r := range resp {
				if werr := sc.WriteMsg(r); werr != nil {
					return
				}
			}
			for range maxStreamHandshakePieces {
				n, rerr := sc.ReadMsg(buf)
				if rerr != nil {
					return
				}
				resp, se, k, err = s.keys.accept(s.cfg, buf[:n], only, remoteUDP)
				if k != nil {
					only = k.at
				}
				for _, r := range resp {
					if werr := sc.WriteMsg(r); werr != nil {
						return
					}
				}
				if err == nil {
					break
				}
				if !errors.Is(err, crypto.ErrMore) {
					if n, due := s.keys.failed.count(time.Now()); due {
						s.cfg.logf("%d stream handshake(s) did not complete, the latest from %v: %v", n, conn.RemoteAddr(), err)
					}
					return
				}
			}
			if err != nil {
				return
			}
			sess, key = se, k
		} else if err != nil {
			if n, due := s.keys.failed.count(time.Now()); due {
				s.cfg.logf("%d stream handshake(s) did not complete, the latest from %v: %v", n, conn.RemoteAddr(), err)
			}
			if len(resp) > 0 {
				for _, r := range resp {
					_ = sc.WriteMsg(r)
				}
				return
			}
			if s.cfg.TCPMasquerade != "" {
				pre := make([]byte, 2+msgLen)
				copy(pre[:2], hdr[:])
				copy(pre[2:], buf[:msgLen])
				s.serveMasquerade(ctx, conn, pre)
			}
			return
		} else {
			for _, r := range resp {
				if err := sc.WriteMsg(r); err != nil {
					return
				}
			}
			sess, key = se, k
		}
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return
	}
	doneHeld, ok := s.heldBy(cc, key)
	if !ok {
		return
	}
	defer doneHeld()

	l, err := newStreamLink(sess)
	if err != nil {
		return
	}
	if s.hub != nil {
		s.serveHub(sc, l, key)
		return
	}
	up, err := s.newUpstream(ctx, l.ID())
	if err != nil {
		return
	}
	sessionCtx, sessionCancel := context.WithCancel(ctx)
	replyDone := make(chan struct{})
	pulse := startStreamPulse(s.beat, false, sessionCtx.Done(), l, sc, func() {
		s.letGo(l)
		_ = conn.Close()
	})
	defer func() {
		sessionCancel()
		_ = conn.Close()
		_ = up.Close()
		<-replyDone
		pulse.wait()
	}()

	// upstream -> stream (reply path)
	go func() {
		defer close(replyDone)
		for {
			if sessionCtx.Err() != nil {
				return
			}
			app, err := up.ReadApp()
			if err != nil {
				if err == errUpTimeout {
					continue
				}
				_ = conn.Close()
				return
			}
			wire, err := l.Encode(app)
			if err != nil {
				continue
			}
			for _, w := range wire {
				if err := sc.WriteMsg(w); err != nil {
					_ = conn.Close()
					return
				}
			}
		}
	}()

	// stream -> upstream (forward path)
	for {
		n, err := sc.ReadMsg(buf)
		if err != nil {
			return
		}
		evs, err := l.Decode(buf[:n])
		if err != nil {
			continue
		}
		pulse.heard(evs)
		for _, ev := range evs {
			if ev.Type == link.EventReply {
				pulse.send(sessionCtx.Done(), ev.Reply)
			}
			if ev.Type == link.EventData {
				if err := up.WriteApp(ev.Data); err != nil {
					return
				}
			}
		}
	}
}

func (s *StreamServer) letGo(l *link.Link) {
	s.cfg.logf("stream session %d silent: %d question(s) unanswered; letting it go", l.ID(), l.Paths()[0].Asked)
}

func (s *StreamServer) serveHub(sc *streamconn.Conn, l *link.Link, key *serverKey) {
	if err := sc.SetWriteTimeout(s.cfg.idle()); err != nil {
		return
	}
	replies := make(chan []byte, 256)
	done, writerDone := make(chan struct{}), make(chan struct{})
	pulse := startStreamPulse(s.beat, false, done, l, sc, func() {
		s.letGo(l)
		_ = sc.Close()
	})
	defer func() {
		close(done)
		_ = sc.Close()
		<-writerDone
		pulse.wait()
	}()
	go func() {
		defer close(writerDone)
		for {
			select {
			case <-done:
				return
			case reply := <-replies:
				wires, err := l.Encode(reply)
				if err != nil {
					continue
				}
				for _, w := range wires {
					if err := sc.WriteMsg(w); err != nil {
						_ = sc.Close()
						return
					}
				}
			}
		}
	}()
	deliver := func(reply []byte, _ *outgoing) {
		if len(replies) == cap(replies) {
			return
		}
		cp := append([]byte(nil), reply...)
		select {
		case <-done:
		case replies <- cp:
		default:
		}
	}
	var innerAddrs, saidAddrs []netip.Addr
	var reclaimed time.Time
	defer func() {
		for _, ip := range innerAddrs {
			s.hub.unregister(ip, pulse)
		}
	}()
	buf := make([]byte, maxDatagram)
	for {
		n, err := sc.ReadMsg(buf)
		if err != nil {
			return
		}
		evs, err := l.Decode(buf[:n])
		if err != nil {
			continue
		}
		pulse.heard(evs)
		for _, ev := range evs {
			if ev.Type == link.EventReply {
				pulse.send(done, ev.Reply)
			}
			if ev.Type == link.EventAddrs {
				word := s.keys.taken(s.cfg, key, ev.Addrs)
				var gone []netip.Addr
				saidAddrs, innerAddrs, gone = retake(saidAddrs, innerAddrs, word, ev.Six)
				for _, ip := range gone {
					s.hub.unregister(ip, pulse)
				}
				for _, ip := range word {
					if hasAddr(innerAddrs, ip) && s.hub.register(ip, pulse, deliver) {
						s.cfg.logf("stream client claims server's own tunnel address %v", ip)
					}
				}
			}
			if now := time.Now(); ev.Type == link.EventKeepalive || ev.Type == link.EventData && now.Sub(reclaimed) >= reclaimEvery {
				reclaimed = now
				for _, ip := range innerAddrs {
					if s.hub.reclaim(ip, pulse, deliver) {
						s.cfg.logf("two clients share tunnel address %v (stream session %d)", ip, l.ID())
					}
				}
			}
			if ev.Type != link.EventData {
				continue
			}
			if !s.keys.admit(s.cfg, key, ev.Data) {
				continue
			}
			if src, _, ok := innerIPs(ev.Data); ok &&
				!hasAddr(innerAddrs, src) && len(innerAddrs) < maxInnerAddrs {
				innerAddrs = append(innerAddrs, src)
				if s.hub.register(src, pulse, deliver) {
					s.cfg.logf("stream client claims server's own tunnel address %v", src)
				}
			}
			_ = s.hub.fromClient(pulse, ev.Data, s.cfg.ClientToClient, s.cfg.logf)
		}
	}
}

func newStreamServerHub(ln net.Listener, hub *tunHub, cfg Config) *StreamServer {
	s := &StreamServer{ln: ln, keys: newKeyring(cfg), cfg: cfg, hub: hub, splices: make(chan struct{}, lookSpliceMax)}
	if cfg.Users != nil {
		cfg.Users.add(s)
	}
	return s
}

func waitNamedServers(ctx context.Context, cancel context.CancelFunc, errs <-chan namedRunError, count int) error {
	var first namedRunError
	received := 0
	select {
	case <-ctx.Done():
	case first = <-errs:
		received = 1
	}
	cancel()
	for received < count {
		<-errs
		received++
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if first.err == nil {
		return fmt.Errorf("%s stopped unexpectedly", first.name)
	}
	return fmt.Errorf("%s: %w", first.name, first.err)
}

// RunDualTunServer serves VPN clients over both a datagram wire (UDP, fake-TCP,
// or ListenWire "auto" UDP+fake-TCP) and a TCP/TLS stream listener at once,
// sharing one TUN device through a single demultiplexing hub. An optional
// streamCfg overrides cfg for the TCP/TLS StreamServer (e.g. clearing Look when
// tcpLn already terminates outer TLS).
func RunDualTunServer(ctx context.Context, wire packetWire, tcpLn net.Listener, dev tunDevice, cfg Config, streamCfg ...Config) error {
	return RunDualTunServerWith(ctx, wire, tcpLn, dev, cfg, nil, streamCfg...)
}

// RunDualTunServerWith is RunDualTunServer with an optional begins hook invoked
// on the primary wire Server before it runs (enabling Hold/GoOn live reloads).
func RunDualTunServerWith(ctx context.Context, wire packetWire, tcpLn net.Listener, dev tunDevice, cfg Config, begins func(*Server), streamCfg ...Config) error {
	hub := newTunHub(dev)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	sCfg := cfg
	if len(streamCfg) > 0 {
		sCfg = streamCfg[0]
	}
	sCfg.Transport = "udp"
	sCfg.Mesh = nil
	sCfg.Carried = nil
	sCfg.FreePorts = nil
	wireSrv := newMultiTunServerHub(wire, hub, cfg)
	wireSrv.hubExternal = false // wireSrv drives hub.run, alsoCarried, and Hold()/GoOn()
	strSrv := newStreamServerHub(tcpLn, hub, sCfg)
	if begins != nil {
		begins(wireSrv)
	}
	errs := make(chan namedRunError, 2)
	go func() { errs <- namedRunError{"wire", wireSrv.Run(runCtx)} }()
	go func() { errs <- namedRunError{"stream", strSrv.Run(runCtx)} }()
	return waitNamedServers(ctx, cancel, errs, 2)
}

// RunTripleTunServer serves VPN clients over UDP, TCP/TLS stream, and a
// distinct fake-TCP listener simultaneously, sharing one TUN device through a
// single demultiplexing hub. Both UDP and fake-TCP benefit from full v313.05
// auto-disguise, Cap312, CapBack, CapAlong, TSO/sendmmsg, and kernel Fake-TCP
// takeover, while tcpLn serves mobile/non-root TCP/TLS fallback + masquerade.
func RunTripleTunServer(ctx context.Context, udp packetWire, tcpLn net.Listener, ftcp packetWire, dev tunDevice, cfg Config, streamCfg ...Config) error {
	return RunTripleTunServerWith(ctx, udp, tcpLn, ftcp, dev, cfg, nil, streamCfg...)
}

// RunTripleTunServerWith is RunTripleTunServer with an optional begins hook
// invoked on the primary UDP Server before it runs (enabling Hold/GoOn live reloads).
func RunTripleTunServerWith(ctx context.Context, udp packetWire, tcpLn net.Listener, ftcp packetWire, dev tunDevice, cfg Config, begins func(*Server), streamCfg ...Config) error {
	hub := newTunHub(dev)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	udpCfg := cfg
	udpCfg.Transport = "udp"
	sCfg := cfg
	if len(streamCfg) > 0 {
		sCfg = streamCfg[0]
	}
	sCfg.Transport = "udp"
	sCfg.Mesh = nil
	sCfg.Carried = nil
	sCfg.FreePorts = nil
	ftCfg := cfg
	ftCfg.Transport = "faketcp"
	ftCfg.Mesh = nil
	ftCfg.Carried = nil
	ftCfg.FreePorts = nil
	udpSrv := newMultiTunServerHub(udp, hub, udpCfg)
	udpSrv.hubExternal = false // udpSrv drives hub.run, alsoCarried, Mesh, and Hold()/GoOn()
	strSrv := newStreamServerHub(tcpLn, hub, sCfg)
	ftSrv := newMultiTunServerHub(ftcp, hub, ftCfg)
	if begins != nil {
		begins(udpSrv)
	}
	errs := make(chan namedRunError, 3)
	go func() { errs <- namedRunError{"UDP", udpSrv.Run(runCtx)} }()
	go func() { errs <- namedRunError{"stream", strSrv.Run(runCtx)} }()
	go func() { errs <- namedRunError{"fake-TCP", ftSrv.Run(runCtx)} }()
	return waitNamedServers(ctx, cancel, errs, 3)
}

// RunDualUDPFakeTCPServer serves VPN clients over UDP and a distinct-port
// fake-TCP listener simultaneously, sharing one TUN hub without conflating
// their advertised port lists (unlike JoinFakeTCP which assumes same-port auto).
func RunDualUDPFakeTCPServer(ctx context.Context, udp, ftcp packetWire, dev tunDevice, cfg Config) error {
	return RunDualUDPFakeTCPServerWith(ctx, udp, ftcp, dev, cfg, nil)
}

// RunDualUDPFakeTCPServerWith is RunDualUDPFakeTCPServer with an optional
// begins hook invoked on the primary UDP Server before it runs.
func RunDualUDPFakeTCPServerWith(ctx context.Context, udp, ftcp packetWire, dev tunDevice, cfg Config, begins func(*Server)) error {
	hub := newTunHub(dev)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	udpCfg := cfg
	udpCfg.Transport = "udp"
	ftCfg := cfg
	ftCfg.Transport = "faketcp"
	ftCfg.Mesh = nil
	ftCfg.Carried = nil
	ftCfg.FreePorts = nil
	udpSrv := newMultiTunServerHub(udp, hub, udpCfg)
	udpSrv.hubExternal = false // udpSrv drives hub.run, alsoCarried, Mesh, and Hold()/GoOn()
	ftSrv := newMultiTunServerHub(ftcp, hub, ftCfg)
	if begins != nil {
		begins(udpSrv)
	}
	errs := make(chan namedRunError, 2)
	go func() { errs <- namedRunError{"UDP", udpSrv.Run(runCtx)} }()
	go func() { errs <- namedRunError{"fake-TCP", ftSrv.Run(runCtx)} }()
	return waitNamedServers(ctx, cancel, errs, 2)
}

// StreamClient carries one application over a stream-transport session.
type StreamClient struct {
	app     PacketIO
	dial    func(context.Context) (net.Conn, error)
	cfg     Config
	started atomic.Bool
	beat    time.Duration

	traffic
}

type streamClientSession struct {
	conn net.Conn
	sc   *streamconn.Conn
	link *link.Link
}

func NewStreamClient(app PacketIO, dial func(context.Context) (net.Conn, error), cfg Config) *StreamClient {
	return &StreamClient{app: app, dial: dial, cfg: cfg}
}

func (c *StreamClient) Start(ctx context.Context) error {
	if c.app == nil {
		return errors.New("relay: stream client application endpoint is required")
	}
	if c.dial == nil {
		return errors.New("relay: stream client dialer is required")
	}
	if len(c.cfg.PSK) != crypto.PSKSize {
		return fmt.Errorf("relay: stream client PSK must be %d bytes, got %d", crypto.PSKSize, len(c.cfg.PSK))
	}
	if err := c.cfg.Validate(); err != nil {
		return err
	}
	if !c.started.CompareAndSwap(false, true) {
		return errors.New("relay: stream client already started")
	}
	s, err := c.connect(ctx)
	if err != nil {
		c.started.Store(false)
		return err
	}
	if c.cfg.OnSession != nil {
		c.cfg.OnSession(s.conn.RemoteAddr().String(), false)
	}
	go c.supervise(ctx, s)
	return nil
}

func (c *StreamClient) connect(ctx context.Context) (*streamClientSession, error) {
	ctx, cancel := context.WithTimeout(ctx, streamHandshakeTimeout)
	defer cancel()
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()
	sc := streamconn.New(conn, maxDatagram)
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return nil, err
	}
	if c.cfg.lookTLS() {
		tmpl, err := mimic.ChromeTLS()
		if err != nil {
			conn.Close()
			return nil, err
		}
		if c.cfg.LookName == "" {
			conn.Close()
			return nil, errors.New("relay: the look needs the server name to ask for (LookName)")
		}
		tc, sess, err := mimic.TLSClientHandshake(conn, tmpl, c.cfg.PSK, c.cfg.LookName)
		if err != nil {
			conn.Close()
			return nil, err
		}
		l, err := newStreamLink(sess)
		if err != nil {
			conn.Close()
			return nil, err
		}
		if err := conn.SetDeadline(time.Time{}); err != nil {
			conn.Close()
			return nil, err
		}
		return &streamClientSession{conn: conn, sc: streamconn.New(tc, maxDatagram), link: l}, nil
	}

	init, err := c.cfg.newStreamInitiator()
	if err != nil {
		conn.Close()
		return nil, err
	}
	hello, err := init.Hello()
	if err != nil {
		conn.Close()
		return nil, err
	}
	if err := sc.WriteMsg(hello); err != nil {
		conn.Close()
		return nil, err
	}
	buf := make([]byte, maxDatagram)
	n, err := sc.ReadMsg(buf)
	if err != nil {
		conn.Close()
		return nil, err
	}
	sess, err := init.Finish(buf[:n])
	if err != nil {
		conn.Close()
		return nil, err
	}
	l, err := newStreamLink(sess)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if err := upgradeLink(pqIO{read: sc.ReadMsg, write: sc.WriteMsg}, l, 0); err != nil {
		conn.Close()
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return nil, err
	}
	return &streamClientSession{conn: conn, sc: sc, link: l}, nil
}

func newStreamLink(sess *crypto.Session) (*link.Link, error) {
	l, err := link.New(sess, sizing.Window{}, sizing.MaxUDPPayload, sizing.Auto)
	if err == nil {
		l.WantReports(link.ReportEvery)
	}
	return l, err
}

func (c *StreamClient) supervise(ctx context.Context, s *streamClientSession) {
	for {
		began := time.Now()
		c.runSession(ctx, s)
		if ctx.Err() != nil {
			return
		}
		wait, backoff := time.Duration(0), streamReconnectMin
		if time.Since(began) < streamReconnectMin {
			wait = streamReconnectMin
		}
		for {
			if wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			}
			next, err := c.connect(ctx)
			if err == nil {
				c.cfg.logf("stream reconnected")
				s = next
				break
			}
			c.cfg.logf("stream reconnect: %v", err)
			wait, backoff = backoff, min(2*backoff, streamReconnectMax)
		}
	}
}

func (c *StreamClient) runSession(ctx context.Context, s *streamClientSession) {
	sessionCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 2)
	pulse := startStreamPulse(c.beat, true, sessionCtx.Done(), s.link, s.sc, func() {
		c.cfg.logf("stream silent: %d question(s) unanswered; dropping it", s.link.Paths()[0].Asked)
		_ = s.conn.Close()
	})
	defer pulse.wait()
	if len(c.cfg.Inner) > 0 && s.link.SayAddrs(c.cfg.Inner) {
		pulse.tell()
	}
	go func() { done <- c.appToStream(sessionCtx, s.link, s.sc) }()
	go func() { done <- c.streamToApp(s.link, s.sc, pulse) }()
	remaining := 2
	select {
	case <-ctx.Done():
	case err := <-done:
		remaining--
		if err != nil && ctx.Err() == nil {
			c.cfg.logf("stream session ended: %v", err)
		}
	}
	cancel()
	_ = s.conn.Close()
	if w, ok := c.app.(ReadWaker); ok {
		w.WakeRead()
	}
	for remaining > 0 {
		<-done
		remaining--
	}
}

func (c *StreamClient) appToStream(ctx context.Context, l *link.Link, sc *streamconn.Conn) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		app, err := c.app.ReadPacket()
		if err != nil {
			if errors.Is(err, errUpTimeout) {
				continue
			}
			return err
		}
		c.up.Add(uint64(len(app)))
		wire, err := l.Encode(app)
		if err != nil {
			continue
		}
		for _, w := range wire {
			if err := sc.WriteMsg(w); err != nil {
				return err
			}
		}
	}
}

func (c *StreamClient) streamToApp(l *link.Link, sc *streamconn.Conn, pulse *streamPulse) error {
	buf := make([]byte, maxDatagram)
	for {
		n, err := sc.ReadMsg(buf)
		if err != nil {
			return err
		}
		evs, err := l.Decode(buf[:n])
		if err != nil {
			continue
		}
		pulse.heard(evs)
		for _, ev := range evs {
			if ev.Type == link.EventData {
				c.down.Add(uint64(len(ev.Data)))
				if err := c.app.WritePacket(ev.Data); err != nil {
					return err
				}
			}
		}
	}
}

func (c *StreamClient) Stats() Stats {
	return Stats{BytesUp: c.up.Load(), BytesDown: c.down.Load()}
}
func (c *StreamClient) Hops() []link.HopStatus { return nil }
func (c *StreamClient) ActiveServer() int      { return 0 }
func (c *StreamClient) ServerCount() int       { return 1 }
func (c *StreamClient) SwitchTo(i int) error {
	if i == 0 {
		return nil
	}
	return errors.New("relay: stream transport has a single exit (no switching)")
}

func StreamDialer(addr string, tlsConf *tls.Config) func(context.Context) (net.Conn, error) {
	return StreamDialerControl(addr, tlsConf, nil)
}

func StreamDialerControl(addr string, tlsConf *tls.Config, control func(network, address string, c syscall.RawConn) error) func(context.Context) (net.Conn, error) {
	d := &net.Dialer{Control: control, KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 15 * time.Second, Interval: 5 * time.Second, Count: 3}}
	return func(ctx context.Context) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, streamHandshakeTimeout)
		defer cancel()
		c, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		if tlsConf == nil {
			return c, nil
		}
		tc := tls.Client(c, tlsConf)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = c.Close()
			return nil, err
		}
		return tc, nil
	}
}

const (
	lookSpliceDial = 10 * time.Second
	lookSpliceIdle = 60 * time.Second
	lookSpliceMax  = 256
)

type lookAutoOutcome uint8

const (
	lookAutoAccepted lookAutoOutcome = iota
	lookAutoFallbackTLS
	lookAutoDrop
)

func (s *StreamServer) acceptLookAuto(conn net.Conn) (tc *mimic.TLSConn, sess *crypto.Session, key *serverKey, seen []byte, outcome lookAutoOutcome) {
	refuse := func(k int) bool { return s.keys.list()[k].refuse != "" }
	allow := func(now time.Time) bool { return s.keys.gate.open(looking, now) }
	spent := func(d time.Duration, now time.Time) { s.keys.gate.spent(looking, now.Add(-d), now) }
	tc, sess, k, seen, err := s.keys.look.AcceptTLSGated(conn, refuse, streamJunk, allow, spent)
	switch {
	case err == nil:
		sk := s.keys.list()[k]
		if sk.removed.Load() {
			return nil, nil, nil, nil, lookAutoDrop
		}
		return tc, sess, sk, nil, lookAutoAccepted
	case errors.Is(err, mimic.ErrRefusedKey):
		s.keys.noteRefused(s.cfg, s.keys.list()[k], conn.RemoteAddr())
		return nil, nil, nil, nil, lookAutoDrop
	case errors.Is(err, mimic.ErrNotOurs):
		return nil, nil, nil, seen, lookAutoFallbackTLS
	default:
		if n, due := s.keys.failed.count(time.Now()); due {
			s.cfg.logf("%d stream handshake(s) did not complete, the latest from %v: %v", n, conn.RemoteAddr(), err)
		}
		return nil, nil, nil, nil, lookAutoDrop
	}
}

func (s *StreamServer) acceptLook(conn net.Conn) (tc *mimic.TLSConn, sess *crypto.Session, key *serverKey, ok bool) {
	refuse := func(k int) bool { return s.keys.list()[k].refuse != "" }
	allow := func(now time.Time) bool { return s.keys.gate.open(looking, now) }
	spent := func(d time.Duration, now time.Time) { s.keys.gate.spent(looking, now.Add(-d), now) }
	tc, sess, k, seen, err := s.keys.look.AcceptTLSGated(conn, refuse, streamJunk, allow, spent)
	switch {
	case err == nil:
		sk := s.keys.list()[k]
		if sk.removed.Load() {
			return nil, nil, nil, false
		}
		return tc, sess, sk, true
	case errors.Is(err, mimic.ErrRefusedKey):
		s.keys.noteRefused(s.cfg, s.keys.list()[k], conn.RemoteAddr())
	case errors.Is(err, mimic.ErrNotOurs):
		if n, due := s.keys.failed.count(time.Now()); due {
			s.cfg.logf("%d connection(s) did not open with a handshake of this build, the latest from %v: %v", n, conn.RemoteAddr(), err)
		}
	default:
		if n, due := s.keys.failed.count(time.Now()); due {
			s.cfg.logf("%d stream handshake(s) did not complete, the latest from %v: %v", n, conn.RemoteAddr(), err)
		}
		return nil, nil, nil, false
	}
	s.toSite(conn, seen)
	return nil, nil, nil, false
}

func (s *StreamServer) toSite(conn net.Conn, seen []byte) {
	if s.cfg.LookTarget == "" {
		return
	}
	select {
	case s.splices <- struct{}{}:
		defer func() { <-s.splices }()
	default:
		return
	}
	site, err := net.DialTimeout("tcp", s.siteAddress(), lookSpliceDial)
	if err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	mimic.SpliceTCP(conn, seen, site, lookSpliceIdle)
}

func streamJunk(n int) []byte {
	if n < 2 {
		return nil
	}
	out := make([]byte, n)
	if _, err := rand.Read(out); err != nil {
		return nil
	}
	for at := 0; at < n; {
		m := min(n-at-2, 1200)
		if n-at-2-m == 1 {
			m--
		}
		out[at], out[at+1] = byte(m>>8), byte(m)
		at += 2 + m
	}
	return out
}

func (s *StreamServer) watchSite(ctx context.Context) {
	host, _, err := net.SplitHostPort(s.cfg.LookTarget)
	if err != nil || net.ParseIP(host) != nil {
		s.cfg.logf("stream server: the look's site %q is not given by name, so what it answers cannot be asked; the server's answers keep a shape of their own", s.cfg.LookTarget)
		return
	}
	var last string
	for {
		var shapes []mimic.TLSFlight
		var st mimic.SiteTLS
		var err error
		for i := 0; i < lookSiteAsks && ctx.Err() == nil; i++ {
			if st, err = s.askSite(ctx, host); err != nil || !st.Hybrid {
				break
			}
			shapes = append(shapes, mimic.TLSFlight{Suite: st.Suite, Records: st.Flight})
		}
		var now string
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			now = fmt.Sprintf("stream server: the look's site %s did not answer a hello: %v. A stranger's connection will find nothing there", s.cfg.LookTarget, err)
		case !st.Hybrid:
			now = fmt.Sprintf("stream server: the look's site %s does not answer with the post-quantum key exchange this server always answers with (it chose group %#04x): its answer is a kilobyte shorter than this server's, which anyone comparing the two can see. Choose a site that does", s.cfg.LookTarget, st.Group)
		default:
			s.keys.look.SetTLSFlights("", shapes)
			now = fmt.Sprintf("stream server: the look's site %s answers with cipher suite %#04x and records of about %v bytes; this server's answers take that shape", s.cfg.LookTarget, st.Suite, st.Flight)
		}
		if now != last {
			s.cfg.logf("%s", now)
			last = now
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(lookSiteRecheck):
		}
	}
}

func (s *StreamServer) askSite(ctx context.Context, host string) (mimic.SiteTLS, error) {
	tmpl, err := mimic.ChromeTLS()
	if err != nil {
		return mimic.SiteTLS{}, err
	}
	conn, err := (&net.Dialer{Timeout: lookSpliceDial}).DialContext(ctx, "tcp", s.siteAddress())
	if err != nil {
		return mimic.SiteTLS{}, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	return mimic.ProbeSiteTLS(conn, tmpl, host, lookSiteWait)
}

func (s *StreamServer) siteAddress() string {
	if a := s.siteAddr.Load(); a != nil {
		return *a
	}
	ta, err := net.ResolveTCPAddr("tcp", s.cfg.LookTarget)
	if err != nil {
		return s.cfg.LookTarget
	}
	addr := ta.String()
	s.siteAddr.CompareAndSwap(nil, &addr)
	return *s.siteAddr.Load()
}

// ---- StreamServer Users / peerServer integration ----

func (s *StreamServer) ring() *keyring { return s.keys }
func (s *StreamServer) config() Config { return s.cfg }

type countConn struct {
	net.Conn
	in, out atomic.Uint64
}

func (c *countConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.in.Add(uint64(n))
	return n, err
}

func (c *countConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.out.Add(uint64(n))
	return n, err
}

func (c *countConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (s *StreamServer) heldBy(conn *countConn, key *serverKey) (done func(), ok bool) {
	s.connMu.Lock()
	if s.conns == nil {
		s.conns = make(map[*countConn]*serverKey)
	}
	if key.removed.Load() {
		s.connMu.Unlock()
		_ = conn.Close()
		return nil, false
	}
	s.conns[conn] = key
	s.connMu.Unlock()
	return func() { s.ended(conn) }, true
}

func (s *StreamServer) ended(conn *countConn) {
	s.connMu.Lock()
	key, ok := s.conns[conn]
	delete(s.conns, conn)
	s.connMu.Unlock()
	if ok {
		key.in.Add(conn.in.Load())
		key.out.Add(conn.out.Load())
	}
}

func (s *StreamServer) closeRemoved() int {
	s.connMu.Lock()
	var gone []*countConn
	for c, key := range s.conns {
		if key.removed.Load() {
			gone = append(gone, c)
		}
	}
	s.connMu.Unlock()
	for _, c := range gone {
		_ = c.Close()
		s.ended(c)
	}
	return len(gone)
}

func (s *StreamServer) liveBytes(sk *serverKey) (in, out uint64, sessions int) {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	for c, key := range s.conns {
		if key == sk {
			in, out, sessions = in+c.in.Load(), out+c.out.Load(), sessions+1
		}
	}
	return in, out, sessions
}

func (s *StreamServer) flowsOf(func(FlowStat)) {}
''')

write_file('internal/mimic/tlslook_stream.go', r'''// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
)

// Stream-oriented Chrome 159 TLS 1.3 mimicry over a real TCP connection,
// carried forward as a Yamabiko overlay for mobile/non-root TCP fallback where
// raw Fake-TCP sockets are unavailable.

const (
	recMaxPlain      = 1 << 14
	tlsFlightRecords = 8
	tlsPendMax       = recMaxPlain
)

// tlsStreams are the two directions' stream ciphers of a connection.
func tlsStreams(psk, ephC, ephS []byte) (c2s, s2c cipher.Stream, err error) {
	one := func(label string) (cipher.Stream, error) {
		k, err := hkdf.Expand(sha256.New, psk, label+string(ephC)+string(ephS), 32)
		if err != nil {
			return nil, err
		}
		b, err := aes.NewCipher(k)
		if err != nil {
			return nil, err
		}
		return cipher.NewCTR(b, make([]byte, aes.BlockSize)), nil
	}
	if c2s, err = one("tsubasa tls stream c2s|"); err != nil {
		return nil, nil, err
	}
	s2c, err = one("tsubasa tls stream s2c|")
	return c2s, s2c, err
}

// TLSConn is a connection after the handshake: what is written to it goes out
// as application-data records and what is read comes from them. One reader and
// one writer may use it at the same time.
type TLSConn struct {
	net.Conn
	rmu    sync.Mutex
	in     cipher.Stream
	remain int // bytes of the record being read that have not been read yet
	skip   int // application-data records still to discard: a client's Finished

	wmu      sync.Mutex
	wwake    *sync.Cond
	out      cipher.Stream
	pend     []byte
	poff     int
	flushing bool
	werr     error
	wbuf     []byte
}

func newTLSConn(conn net.Conn, in, out cipher.Stream, skip int) *TLSConn {
	c := &TLSConn{Conn: conn, in: in, out: out, skip: skip}
	c.wwake = sync.NewCond(&c.wmu)
	return c
}

// readRecordSeen reads one record's header and body from r, appending every
// byte read to *seen when seen is not nil.
func readRecordSeen(r io.Reader, limit int, seen *[]byte) (typ byte, body []byte, err error) {
	var hdr [recHeaderLen]byte
	n, err := io.ReadFull(r, hdr[:])
	if seen != nil {
		*seen = append(*seen, hdr[:n]...)
	}
	if err != nil {
		return 0, nil, err
	}
	size := int(binary.BigEndian.Uint16(hdr[3:]))
	if hdr[1] != 3 || size == 0 || size > limit {
		return 0, nil, fmt.Errorf("mimic: a record of type %d, version %#x and %d bytes", hdr[0], hdr[1:3], size)
	}
	body = make([]byte, size)
	n, err = io.ReadFull(r, body)
	if seen != nil {
		*seen = append(*seen, body[:n]...)
	}
	return hdr[0], body, err
}

func (c *TLSConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for c.remain == 0 {
		var hdr [recHeaderLen]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			return 0, err
		}
		size := int(binary.BigEndian.Uint16(hdr[3:]))
		if hdr[1] != 3 || size == 0 {
			return 0, fmt.Errorf("mimic: a record of type %d, version %#x and %d bytes", hdr[0], hdr[1:3], size)
		}
		switch {
		case hdr[0] == recChangeCipherSpec, hdr[0] == recApplicationData && c.skip > 0:
			if hdr[0] == recApplicationData {
				c.skip--
			}
			if _, err := io.CopyN(io.Discard, c.Conn, int64(size)); err != nil {
				return 0, err
			}
		case hdr[0] != recApplicationData:
			return 0, fmt.Errorf("mimic: a record of type %d after the handshake", hdr[0])
		default:
			c.remain = size
		}
	}
	if len(p) == 0 {
		return 0, nil
	}
	n, err := c.Conn.Read(p[:min(len(p), c.remain)])
	c.in.XORKeyStream(p[:n], p[:n])
	c.remain -= n
	if n > 0 {
		err = nil
	}
	return n, err
}

func (c *TLSConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	for c.werr == nil && len(c.pend)-c.poff >= tlsPendMax {
		c.wwake.Wait()
	}
	if c.werr != nil {
		return 0, c.werr
	}
	if c.poff > 0 && len(c.pend)+len(p) > cap(c.pend) {
		c.pend = c.pend[:copy(c.pend, c.pend[c.poff:])]
		c.poff = 0
	}
	c.pend = append(c.pend, p...)
	if !c.flushing {
		c.flushing = true
		go c.flush()
	}
	return len(p), nil
}

func (c *TLSConn) flush() {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	for c.werr == nil && c.poff < len(c.pend) {
		chunk := c.pend[c.poff:min(len(c.pend), c.poff+recMaxPlain)]
		c.wbuf = append(c.wbuf[:0], recApplicationData, 3, 3, byte(len(chunk)>>8), byte(len(chunk)))
		c.wbuf = append(c.wbuf, chunk...)
		c.out.XORKeyStream(c.wbuf[recHeaderLen:], c.wbuf[recHeaderLen:])
		if c.poff += len(chunk); c.poff == len(c.pend) {
			c.pend, c.poff = c.pend[:0], 0
		}
		c.wwake.Broadcast()
		c.wmu.Unlock()
		_, err := c.Conn.Write(c.wbuf)
		c.wmu.Lock()
		if err != nil {
			c.werr = err
		}
		c.wwake.Broadcast()
	}
	c.flushing = false
	c.wwake.Broadcast()
}

// Flush waits until everything written has been handed to the network, or fails.
func (c *TLSConn) Flush() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	for c.werr == nil && (c.flushing || c.poff < len(c.pend)) {
		c.wwake.Wait()
	}
	return c.werr
}

// TLSClientHandshake opens a session over conn for psk, as a browser opens a
// TLS 1.3 connection to serverName (with two distinct X25519 keys, matching
// Chrome 159 / hello=browser).
func TLSClientHandshake(conn net.Conn, tmpl *Template, psk []byte, serverName string) (*TLSConn, *crypto.Session, error) {
	return TLSClientHandshakeWith(conn, tmpl, psk, serverName, false)
}

// TLSClientHandshakeWith is TLSClientHandshake with explicit control over
// oneKey (true reuses the hybrid X25519 key in the standalone X25519 share for
// legacy compatibility; false generates a distinct key as Chrome 159 does).
func TLSClientHandshakeWith(conn net.Conn, tmpl *Template, psk []byte, serverName string, oneKey bool) (*TLSConn, *crypto.Session, error) {
	hi, err := crypto.NewHybridInitiator(psk)
	if err != nil {
		return nil, nil, err
	}
	init, err := hi.Init(echPayloadLens[mrand.IntN(len(echPayloadLens))] - echNonceLen)
	if err != nil {
		return nil, nil, err
	}
	var random [32]byte
	sessionID, cfg := make([]byte, 32), make([]byte, 1)
	for _, b := range [][]byte{random[:], sessionID, cfg} {
		if _, err := rand.Read(b); err != nil {
			return nil, nil, err
		}
	}
	alone, enc, err := shares(init.X25519, oneKey)
	if err != nil {
		return nil, nil, err
	}
	hello, err := tmpl.Build(Fill{
		Random:     random,
		SessionID:  sessionID,
		ServerName: serverName,
		HybridKey:  append(append([]byte(nil), init.KEMKey...), init.X25519...),
		X25519Key:  alone,
		ECHPayload: echBody(cfg[0], enc, append(append([]byte(nil), init.Nonce...), init.Sealed...)),
	})
	if err != nil {
		return nil, nil, err
	}
	ch, _, err := ParseClientHello(hello)
	if err != nil {
		return nil, nil, err
	}
	if _, err := conn.Write(appendRecord(nil, recHandshake, 0x0301, hello)); err != nil {
		return nil, nil, err
	}

	typ, body, err := readRecordSeen(conn, recMaxCipher, nil)
	if err != nil {
		return nil, nil, err
	}
	if typ != recHandshake {
		return nil, nil, fmt.Errorf("mimic: the server's first record is of type %d", typ)
	}
	sh, n, err := ParseServerHello(body)
	if err != nil || n != len(body) {
		return nil, nil, errors.New("mimic: the server's first record is not a ServerHello")
	}
	if err := CheckServerHello(ch, sh); err != nil {
		return nil, nil, err
	}
	ks, ok := sh.ServerKeyShare()
	if !ok || ks.Group != GroupX25519MLKEM768 || len(ks.Key) != hybridServerShareLen {
		return nil, nil, errors.New("mimic: the ServerHello has no hybrid key share")
	}
	ct, ephS := ks.Key[:crypto.HybridKEMCipherSize], ks.Key[crypto.HybridKEMCipherSize:]
	var sess *crypto.Session
	for seen := 0; sess == nil; {
		if typ, body, err = readRecordSeen(conn, recMaxCipher, nil); err != nil {
			if seen > 0 {
				return nil, nil, fmt.Errorf("%w: no reply among the server's %d records (%v)", crypto.ErrAuth, seen, err)
			}
			return nil, nil, err
		}
		if typ == recChangeCipherSpec {
			continue
		}
		if seen++; typ != recApplicationData || seen > tlsFlightRecords {
			return nil, nil, fmt.Errorf("%w: no reply among the server's first records", crypto.ErrAuth)
		}
		if len(body) < tlsReplyMin {
			continue
		}
		sess, err = hi.Finish(&crypto.HybridReply{X25519: ephS, KEMCipher: ct, Nonce: body[:echNonceLen], Sealed: body[echNonceLen:]})
		if err != nil && !errors.Is(err, crypto.ErrAuth) {
			return nil, nil, err
		}
	}
	c2s, s2c, err := tlsStreams(psk, init.X25519, ephS)
	if err != nil {
		return nil, nil, err
	}
	fin := make([]byte, tlsFinishedLen(sh.Suite))
	if _, err := rand.Read(fin); err != nil {
		return nil, nil, err
	}
	out := appendRecord(nil, recChangeCipherSpec, 0x0303, []byte{1})
	if _, err := conn.Write(appendRecord(out, recApplicationData, 0x0303, fin)); err != nil {
		return nil, nil, err
	}
	return newTLSConn(conn, s2c, c2s, 0), sess, nil
}

// AcceptTLS reads the opening of a TCP connection and, if it is a ClientHello
// carrying a valid hybrid init under one of the server's passwords, answers it
// and returns the TLSConn, session, and key index.
func (s *Server) AcceptTLS(conn net.Conn, refuse func(key int) bool, junk func(n int) []byte) (tc *TLSConn, sess *crypto.Session, key int, seen []byte, err error) {
	return s.AcceptTLSGated(conn, refuse, junk, nil, nil)
}

// AcceptTLSGated is AcceptTLS bounded by an optional key-trial gate. Before
// trying the server's passwords on a ClientHello carrying a hybrid init,
// allow(now) is consulted; if it returns false, the key trial is skipped and
// ErrNotOurs is returned with all consumed bytes in seen. When a key trial
// fails to authenticate, spent(elapsed, now) is charged only the CPU time of
// the key trial (never network read latency).
func (s *Server) AcceptTLSGated(
	conn net.Conn,
	refuse func(key int) bool,
	junk func(n int) []byte,
	allow func(time.Time) bool,
	spent func(time.Duration, time.Time),
) (tc *TLSConn, sess *crypto.Session, key int, seen []byte, err error) {
	notOurs := func(why any) (*TLSConn, *crypto.Session, int, []byte, error) {
		return nil, nil, 0, seen, fmt.Errorf("%w: %v", ErrNotOurs, why)
	}
	typ, body, err := readRecordSeen(conn, recHeaderLen+maxHello, &seen)
	if err != nil {
		return notOurs(err)
	}
	if typ != recHandshake || len(body) < 4 || body[0] != 1 || 4+(int(body[1])<<16|int(body[2])<<8|int(body[3])) != len(body) {
		return notOurs("the first record is not one ClientHello")
	}
	ch, _, err := ParseClientHello(body)
	if err != nil {
		return notOurs(err)
	}
	init, suite, ok := hybridInitOf(ch)
	if !ok || len(ch.SessionID) != 32 {
		return notOurs("no hybrid init in the hello")
	}
	start := time.Now()
	if allow != nil && !allow(start) {
		return notOurs("over the time allowed for unauthenticated handshakes")
	}
	sizes, at := []int{tlsFlightMin + mrand.IntN(tlsFlightMax-tlsFlightMin+1)}, 0
	if shape, ok := s.tlsFlight(ch.ServerName()); ok {
		if isTLS13Suite(shape.Suite) && slices.Contains(ch.CipherSuites, shape.Suite) {
			suite = shape.Suite
		}
		if i := slices.IndexFunc(shape.Records, func(n int) bool { return n >= tlsReplyMin && n <= recMaxCipher }); i >= 0 {
			sizes, at = shape.Records, i
		}
	}
	reply, sess, key, err := s.resp.AcceptHybrid(init, -1, sizes[at]-echNonceLen)
	if reply == nil {
		if spent != nil {
			spent(time.Since(start), time.Now())
		}
		return notOurs(err)
	}
	if refuse != nil && refuse(key) {
		return nil, nil, key, seen, ErrRefusedKey
	}
	refusal := err

	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, nil, 0, nil, err
	}
	sh, err := BuildServerHello(ServerHelloFill{
		Random:      random,
		SessionID:   ch.SessionID,
		Suite:       suite,
		Group:       GroupX25519MLKEM768,
		KeyExchange: append(append([]byte(nil), reply.KEMCipher...), reply.X25519...),
	})
	if err != nil {
		return nil, nil, 0, nil, err
	}
	out := appendRecord(nil, recHandshake, 0x0303, sh)
	out = appendRecord(out, recChangeCipherSpec, 0x0303, []byte{1})
	for _, n := range sizes[:at] {
		filler := make([]byte, n)
		if _, err := rand.Read(filler); err != nil {
			return nil, nil, 0, nil, err
		}
		out = appendRecord(out, recApplicationData, 0x0303, filler)
	}
	out = appendRecord(out, recApplicationData, 0x0303, append(append([]byte(nil), reply.Nonce...), reply.Sealed...))
	if refusal != nil {
		_, _ = conn.Write(out)
		return nil, nil, key, nil, refusal
	}
	c2s, s2c, err := tlsStreams(s.key(key), init.X25519, reply.X25519)
	if err != nil {
		return nil, nil, 0, nil, err
	}
	for _, n := range sizes[at+1:] {
		if junk == nil {
			break
		}
		body := junk(n)
		if len(body) != n || n > recMaxPlain {
			break
		}
		s2c.XORKeyStream(body, body)
		out = appendRecord(out, recApplicationData, 0x0303, body)
	}
	if _, err := conn.Write(out); err != nil {
		return nil, nil, 0, nil, err
	}
	return newTLSConn(conn, c2s, s2c, 1), sess, key, nil, nil
}

// SpliceTCP carries a connection that is not ours to the real site: head, the
// bytes already read from conn, then everything either end sends, until one of
// them closes or neither has sent anything for idle.
func SpliceTCP(conn net.Conn, head []byte, site net.Conn, idle time.Duration) {
	defer conn.Close()
	defer site.Close()
	if len(head) > 0 {
		_ = site.SetWriteDeadline(time.Now().Add(idle))
		if _, err := site.Write(head); err != nil {
			return
		}
	}
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		buf := make([]byte, 32<<10)
		for {
			_ = src.SetReadDeadline(time.Now().Add(idle))
			n, err := src.Read(buf)
			if n > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(idle))
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		if tc, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}
	go pipe(site, conn)
	go pipe(conn, site)
	<-done
	<-done
}
''')

patch('version/version.go', [
    ('//\n// What two ends need in common is still what they settle in the handshake\n// (crypto.Version and the capabilities), not this.\nvar Version = "314-dev"\n\n// String is the line a command prints for -version. Its last item is what does\n// the error correction\'s arithmetic on this processor (gfni512, gfni, avx2,\n',
     '//\n// What two ends need in common is still what they settle in the handshake\n// (crypto.Version and the capabilities), not this.\nvar Version = "314.03-yamabiko"\n\n// String is the line a command prints for -version. Its last item is what does\n// the error correction\'s arithmetic on this processor (gfni512, gfni, avx2,\n'),
])

patch('internal/obfs/obfs.go', [
    ('const (\n\tModePlain Mode = iota // random prefix: the whole datagram uniformly random\n\tModeTLS               // a TLS application-data record header\n)\n\n// String renders a Mode for logs/scorecards.\n',
     'const (\n\tModePlain Mode = iota // random prefix: the whole datagram uniformly random\n\tModeTLS               // a TLS application-data record header\n\tModeQUIC              // RFC 9000 QUIC 1-RTT short header (01xxxxxx + 4-byte pseudo-DCID)\n\tModeDTLS              // DTLS 1.2 application-data record header (17 fe fd 00 01)\n)\n\n// String renders a Mode for logs/scorecards.\n'),
    ('\t\treturn "plain"\n\tcase ModeTLS:\n\t\treturn "tls"\n\tdefault:\n\t\treturn "mode?"\n\t}\n',
     '\t\treturn "plain"\n\tcase ModeTLS:\n\t\treturn "tls"\n\tcase ModeQUIC:\n\t\treturn "quic"\n\tcase ModeDTLS:\n\t\treturn "dtls"\n\tdefault:\n\t\treturn "mode?"\n\t}\n'),
    ('// Obfuscator wraps/unwraps wire datagrams. Safe for concurrent use; the mode\n// may be changed concurrently with Wrap/Unwrap.\ntype Obfuscator struct {\n\tctr  *vaes.CTR\n\tmode atomic.Int32 // Mode\n}\n\n// New derives an AES-256 obfuscation key from the PSK (domain-separated from the\n// data-plane keys) and returns an Obfuscator using the given initial mode.\nfunc New(psk []byte, mode Mode) *Obfuscator {\n\tkey := sha256.Sum256(append([]byte("tsubasa-obfs-v1\\x00"), psk...))\n\to := &Obfuscator{ctr: vaes.NewCTR(key[:])}\n\to.mode.Store(int32(mode))\n\treturn o\n}\n',
     '// Obfuscator wraps/unwraps wire datagrams. Safe for concurrent use; the mode\n// may be changed concurrently with Wrap/Unwrap.\ntype Obfuscator struct {\n\tctr     *vaes.CTR\n\tcidMask [4]byte      // PSK-derived mask turning session IDs into opaque QUIC DCIDs\n\tmode    atomic.Int32 // Mode\n}\n\n// New derives an AES-256 obfuscation key from the PSK (domain-separated from the\n// data-plane keys) and returns an Obfuscator using the given initial mode.\nfunc New(psk []byte, mode Mode) *Obfuscator {\n\tkey := sha256.Sum256(append([]byte("tsubasa-obfs-v1\\x00"), psk...))\n\tcidHash := sha256.Sum256(append([]byte("tsubasa-cid-v1\\x00"), psk...))\n\to := &Obfuscator{ctr: vaes.NewCTR(key[:])}\n\tcopy(o.cidMask[:], cidHash[:4])\n\to.mode.Store(int32(mode))\n\treturn o\n}\n'),
    ('func (o *Obfuscator) wrap(out, pkt []byte) {\n\tnonce := out[prefixLen : prefixLen+nonceLen]\n\tbody := out[prefixLen+nonceLen:]\n\tif o.Mode() == ModeTLS {\n\t\trecord(out)\n\t\tmustRand(nonce)\n\t} else {\n\t\t// Random prefix + nonce in one draw: no fixed bytes anywhere.\n\t\tmustRand(out[:prefixLen+nonceLen])\n\t}\n',
     'func (o *Obfuscator) wrap(out, pkt []byte) {\n\tnonce := out[prefixLen : prefixLen+nonceLen]\n\tbody := out[prefixLen+nonceLen:]\n\tswitch o.Mode() {\n\tcase ModeTLS:\n\t\trecord(out)\n\t\tmustRand(nonce)\n\tcase ModeQUIC:\n\t\t// RFC 9000 QUIC 1-RTT Short Header: Header Form=0, Fixed Bit=1,\n\t\t// remaining 6 bits protected/random, followed by a 4-byte DCID.\n\t\tmustRand(out[:prefixLen+nonceLen])\n\t\tout[0] = 0x40 | (out[0] & 0x3F)\n\t\tif len(pkt) >= 4 && (pkt[0]|pkt[1]|pkt[2]|pkt[3]) != 0 {\n\t\t\tout[1] = pkt[0] ^ o.cidMask[0]\n\t\t\tout[2] = pkt[1] ^ o.cidMask[1]\n\t\t\tout[3] = pkt[2] ^ o.cidMask[2]\n\t\t\tout[4] = pkt[3] ^ o.cidMask[3]\n\t\t}\n\tcase ModeDTLS:\n\t\t// DTLS 1.2 Application Data magic + version + epoch 1.\n\t\tout[0], out[1], out[2], out[3], out[4] = 0x17, 0xfe, 0xfd, 0x00, 0x01\n\t\tmustRand(nonce)\n\tdefault:\n\t\t// Random prefix + nonce in one draw: no fixed bytes anywhere.\n\t\tmustRand(out[:prefixLen+nonceLen])\n\t}\n'),
])

patch('relay/config.go', [
    ('\tif c.Paths < 0 || c.Paths > crypto.MaxPaths {\n\t\treturn fmt.Errorf("relay config: paths %d out of range 1..%d", c.Paths, crypto.MaxPaths)\n\t}\n\tif c.ObfsPrefix != "" && c.ObfsPrefix != "none" && c.ObfsPrefix != "tls" {\n\t\treturn fmt.Errorf("relay config: invalid obfs prefix %q", c.ObfsPrefix)\n\t}\n\tswitch c.Look {\n',
     '\tif c.Paths < 0 || c.Paths > crypto.MaxPaths {\n\t\treturn fmt.Errorf("relay config: paths %d out of range 1..%d", c.Paths, crypto.MaxPaths)\n\t}\n\tif c.ObfsPrefix != "" && c.ObfsPrefix != "none" && c.ObfsPrefix != "tls" && c.ObfsPrefix != "quic" && c.ObfsPrefix != "dtls" {\n\t\treturn fmt.Errorf("relay config: invalid obfs prefix %q", c.ObfsPrefix)\n\t}\n\tswitch c.Look {\n'),
])

patch('relay/obfswire.go', [
    ('// the wire. In places a TCP flow is blocked whose first data looks random, and not one that begins\n// as TLS; over UDP nothing begins as a TLS record does.\nfunc (c Config) obfsMode() obfs.Mode {\n\tif c.ObfsPrefix == "tls" || c.ObfsPrefix == "" && c.Transport == "faketcp" {\n\t\treturn obfs.ModeTLS\n\t}\n\treturn obfs.ModePlain\n}\n\n// newObf builds the Obfuscator an initiator OWNS across re-handshakes, so an\n',
     '// the wire. In places a TCP flow is blocked whose first data looks random, and not one that begins\n// as TLS; over UDP nothing begins as a TLS record does.\nfunc (c Config) obfsMode() obfs.Mode {\n\tswitch c.ObfsPrefix {\n\tcase "tls":\n\t\treturn obfs.ModeTLS\n\tcase "quic":\n\t\treturn obfs.ModeQUIC\n\tcase "dtls":\n\t\treturn obfs.ModeDTLS\n\tcase "":\n\t\tif c.Transport == "faketcp" {\n\t\t\treturn obfs.ModeTLS\n\t\t}\n\t\treturn obfs.ModePlain\n\tdefault:\n\t\treturn obfs.ModePlain\n\t}\n}\n\n// newObf builds the Obfuscator an initiator OWNS across re-handshakes, so an\n'),
])

patch('relay/pq.go', [
    ('\treturn nil\n}\n\n// announced is caps as this configuration announces them: tests take parts out.\nfunc (c Config) announced(caps crypto.Caps) crypto.Caps {\n\tif c.bare {\n',
     '\treturn nil\n}\n\n// withoutMask combines the internal test mask with exported compatibility flags.\nfunc (c Config) withoutMask() crypto.Caps {\n\twithout := c.without | c.Without\n\tif c.DisablePQ {\n\t\twithout |= crypto.CapPQ\n\t}\n\treturn without\n}\n\n// announced is caps as this configuration announces them: tests take parts out.\nfunc (c Config) announced(caps crypto.Caps) crypto.Caps {\n\tif c.bare {\n'),
    ('\tif c.FEC.Enabled {\n\t\tcaps |= crypto.CapAlong\n\t}\n\treturn caps &^ c.without\n}\n\n// newInitiator is a handshake initiator announcing what this configuration does.\n',
     '\tif c.FEC.Enabled {\n\t\tcaps |= crypto.CapAlong\n\t}\n\treturn caps &^ c.withoutMask()\n}\n\n// newInitiator is a handshake initiator announcing what this configuration does.\n'),
    ('\tif err == nil {\n\t\ti.Announce(c.announced(crypto.Capabilities))\n\t}\n\tif err == nil && c.without&(crypto.CapPQ|crypto.Cap312) == 0 {\n\t\terr = i.InPieces(inThirds)\n\t}\n\treturn i, err\n}\n',
     '\tif err == nil {\n\t\ti.Announce(c.announced(crypto.Capabilities))\n\t}\n\tif err == nil && c.withoutMask()&(crypto.CapPQ|crypto.Cap312) == 0 {\n\t\terr = i.InPieces(inThirds)\n\t}\n\treturn i, err\n}\n\n// newStreamInitiator is a single-message handshake initiator for reliable TCP/TLS\n// stream transports (stream.go). It deliberately omits InPieces() so StreamClient\n// sends a single Init datagram and upgrades PQ via upgradeLink, staying 100%\n// compatible with v312/v313 StreamServer and native mobile StreamClient builds.\nfunc (c Config) newStreamInitiator() (*crypto.Initiator, error) {\n\ti, err := crypto.NewInitiator(c.PSK)\n\tif err == nil {\n\t\ti.Announce(c.announced(crypto.Capabilities))\n\t}\n\treturn i, err\n}\n'),
])

patch('relay/relay.go', [
    ('import (\n\t"cmp"\n\t"context"\n\t"encoding/binary"\n',
     'import (\n\t"cmp"\n\t"context"\n\t"crypto/tls"\n\t"encoding/binary"\n'),
    ('\tServers    func(netip.Addr) bool\n\tWorkers    int           // Server: parallel receive workers via SO_REUSEPORT (Linux; <=1 -> single)\n\tAutotune   time.Duration // Client: try the obfuscation\'s prefixes and keep the one that loses less, this often (0 = off)\n\tObfs       bool          // Client: wrap the wire in the PSK-keyed obfuscation layer (a server answers in what its client wears)\n\tObfsPrefix string        // what a datagram begins with under Obfs: "none", nothing that is known; "tls", as a TLS record does; "", what suits the wire (obfsMode)\n\t// Look (Client) is how the wire looks to someone watching it. "": as Obfs\n\t// says. "quic": a session opens as a browser\'s QUIC handshake and every\n\t// packet after is a QUIC short-header packet, in the obfuscation\'s place.\n',
     '\tServers    func(netip.Addr) bool\n\tWorkers    int           // Server: parallel receive workers via SO_REUSEPORT (Linux; <=1 -> single)\n\tAutotune   time.Duration // Client: try the obfuscation\'s prefixes and keep the one that loses less, this often (0 = off)\n\tObfs          bool          // Client: wrap the wire in the PSK-keyed obfuscation layer (a server answers in what its client wears)\n\tObfsPrefix    string        // what a datagram begins with under Obfs: "", "none", "tls", "quic", or "dtls" (obfsMode)\n\tTCPMasquerade string        // Server (TCP/TLS): optional HTTP reverse-proxy target URL for non-tsubasa probes\n\tStreamTLS     *tls.Config   // Server (TCP stream): outer TLS config on a raw TCP listener; StreamServer auto-detects Chrome 159 look=tls first and upgrades non-look connections via tls.Server -> standard TCP/TLS + TCPMasquerade\n\t// Look (Client) is how the wire looks to someone watching it. "": as Obfs\n\t// says. "quic": a session opens as a browser\'s QUIC handshake and every\n\t// packet after is a QUIC short-header packet, in the obfuscation\'s place.\n'),
    ("\tgone     func(*link.Link)                               // told that a server does not have the session any more\n\tback     func()                                         // told that a flow has come back\n\twithout  crypto.Caps                                    // tests: what this end does not announce, as an older one\n\tjudgeOn  int                                            // tests: packets a path is judged on (link.JudgeOn); 0 for the link's own\n\tmtu      int                                            // how long a packet may be on the way to the server; 0: nobody says (routeMTU)\n\twayOutOf func(server *net.UDPAddr) (net.IP, int, error) // tests: wayOut\n",
     "\tgone     func(*link.Link)                               // told that a server does not have the session any more\n\tback     func()                                         // told that a flow has come back\n\tDisablePQ bool                                           // do not announce the post-quantum exchange (crypto.CapPQ)\n\tWithout   crypto.Caps                                    // do not announce these capabilities (for interop/compatibility tests)\n\twithout   crypto.Caps                                    // tests: what this end does not announce, as an older one\n\tjudgeOn  int                                            // tests: packets a path is judged on (link.JudgeOn); 0 for the link's own\n\tmtu      int                                            // how long a packet may be on the way to the server; 0: nobody says (routeMTU)\n\twayOutOf func(server *net.UDPAddr) (net.IP, int, error) // tests: wayOut\n"),
])

patch('relay/hub.go', [
    ('}\n\n// newMultiTunServerHub builds a multi-client UDP server bound to an existing hub\n// whose reader is driven externally (the dual UDP+TCP orchestrator).\nfunc newMultiTunServerHub(conn packetWire, hub *tunHub, cfg Config) *Server {\n\thub.own = cfg.Inner\n\ts := NewServer(conn, nil, cfg)\n\ts.hub = hub\n\ts.hubExternal = true\n\thub.node = cfg.Mesh\n\tup := &hubUpstream{h: hub}\n\ts.newUpstream = func(context.Context, uint32) (upConn, error) { return up, nil }\n\treturn s\n',
     '}\n\n// newMultiTunServerHub builds a multi-client UDP server bound to an existing hub\n// whose reader is driven externally (the dual UDP+TCP / triple orchestrator).\nfunc newMultiTunServerHub(conn packetWire, hub *tunHub, cfg Config) *Server {\n\tif len(cfg.Inner) > 0 {\n\t\thub.own = cfg.Inner\n\t}\n\ts := NewServer(conn, nil, cfg)\n\ts.hub = hub\n\ts.hubExternal = true\n\tif cfg.Mesh != nil {\n\t\thub.node = cfg.Mesh\n\t}\n\tup := &hubUpstream{h: hub}\n\ts.newUpstream = func(context.Context, uint32) (upConn, error) { return up, nil }\n\treturn s\n'),
])

patch('relay/users.go', [
    ('// the shared key, when there is one, is the client "".\ntype Users struct {\n\tmu      sync.Mutex\n\tservers []*Server\n\tpeers   []Peer // as last reloaded; nil: those the servers were made with\n\tnodes   []Peer // the keys of the network\'s nodes (Mesh)\n}\n\n// NewUsers is a control for the servers made with it in Config.Users.\nfunc NewUsers() *Users { return &Users{} }\n\nfunc (u *Users) add(s *Server) {\n\tu.mu.Lock()\n\tdefer u.mu.Unlock()\n\tu.servers = append(u.servers, s)\n\tif u.peers != nil { // made after a reload: it has what that gave the others\n\t\ts.keys.update(s.cfg, keysOf(s, u.peers, u.nodes))\n\t}\n}\n\n// keysOf is the keys that a server is given: the clients\', and the nodes\' where it is a node\'s.\n// (The server of what chains carry is none, and had them: a session under one was taken for a\n// node\'s, and there was no network to take it to.)\nfunc keysOf(s *Server, clients, nodes []Peer) []Peer {\n\tif s.cfg.Mesh == nil {\n\t\treturn staying(clients)\n\t}\n\treturn append(slices.Clone(clients), nodes...)\n}\n',
     '// the shared key, when there is one, is the client "".\ntype Users struct {\n\tmu      sync.Mutex\n\tservers []peerServer\n\tpeers   []Peer // as last reloaded; nil: those the servers were made with\n\tnodes   []Peer // the keys of the network\'s nodes (Mesh)\n}\n\n// peerServer is a server that tells its clients by their keys.\ntype peerServer interface {\n\tring() *keyring\n\tconfig() Config\n\tcloseRemoved() int                                      // closes what the keys removed had open; the sessions closed\n\tliveBytes(sk *serverKey) (in, out uint64, sessions int) // of its open sessions under sk\n\tflowsOf(add func(FlowStat))\n}\n\n// NewUsers is a control for the servers made with it in Config.Users.\nfunc NewUsers() *Users { return &Users{} }\n\nfunc (u *Users) add(s peerServer) {\n\tu.mu.Lock()\n\tdefer u.mu.Unlock()\n\tu.servers = append(u.servers, s)\n\tif u.peers != nil { // made after a reload: it has what that gave the others\n\t\ts.ring().update(s.config(), keysOf(s, u.peers, u.nodes))\n\t}\n}\n\n// keysOf is the keys that a server is given: the clients\', and the nodes\' where it is a node\'s.\n// (The server of what chains carry is none, and had them: a session under one was taken for a\n// node\'s, and there was no network to take it to.)\nfunc keysOf(s peerServer, clients, nodes []Peer) []Peer {\n\tif s.config().Mesh == nil {\n\t\treturn staying(clients)\n\t}\n\treturn append(slices.Clone(clients), nodes...)\n}\n'),
    ('func (u *Users) Reload(peers []Peer) (Reloaded, error) {\n\tu.mu.Lock()\n\tdefer u.mu.Unlock()\n\tif len(u.servers) > 0 && len(u.servers[0].cfg.PSK) == 0 && len(peers) == 0 {\n\t\treturn Reloaded{}, errors.New("relay: no shared password and no clients: nobody would be served")\n\t}\n\tres, err := u.takeLocked(peers, u.nodes)\n',
     'func (u *Users) Reload(peers []Peer) (Reloaded, error) {\n\tu.mu.Lock()\n\tdefer u.mu.Unlock()\n\tif len(u.servers) > 0 && len(u.servers[0].config().PSK) == 0 && len(peers) == 0 {\n\t\treturn Reloaded{}, errors.New("relay: no shared password and no clients: nobody would be served")\n\t}\n\tres, err := u.takeLocked(peers, u.nodes)\n'),
    ('\tdefer u.mu.Unlock()\n\tpeers := u.peers\n\tif peers == nil && len(u.servers) > 0 {\n\t\tpeers = u.servers[0].cfg.Peers\n\t}\n\t_, err := u.takeLocked(peers, nodes)\n\tif err == nil {\n',
     '\tdefer u.mu.Unlock()\n\tpeers := u.peers\n\tif peers == nil && len(u.servers) > 0 {\n\t\tpeers = u.servers[0].config().Peers\n\t}\n\t_, err := u.takeLocked(peers, nodes)\n\tif err == nil {\n'),
    ('\t\treturn res, errors.New("relay: no server to reload")\n\t}\n\tcfg := u.servers[0].cfg\n\tcfg.Peers = append(slices.Clone(clients), nodes...)\n\tif err := errors.Join(cfg.validatePeers(), Onward(clients, cfg.Mesh != nil)); err != nil {\n\t\treturn res, err\n\t}\n\tadded, removed := map[string][]*serverKey{}, map[string][]*serverKey{}\n\tfor _, s := range u.servers {\n\t\ta, r := s.keys.update(s.cfg, keysOf(s, clients, nodes))\n\t\tres.SessionsClosed += s.closeRemoved()\n\t\tfor _, sk := range a {\n\t\t\tadded[sk.name] = append(added[sk.name], sk)\n',
     '\t\treturn res, errors.New("relay: no server to reload")\n\t}\n\tcfg := u.servers[0].config()\n\tcfg.Peers = append(slices.Clone(clients), nodes...)\n\tif err := errors.Join(cfg.validatePeers(), Onward(clients, cfg.Mesh != nil)); err != nil {\n\t\treturn res, err\n\t}\n\tadded, removed := map[string][]*serverKey{}, map[string][]*serverKey{}\n\tfor _, s := range u.servers {\n\t\ta, r := s.ring().update(s.config(), keysOf(s, clients, nodes))\n\t\tres.SessionsClosed += s.closeRemoved()\n\t\tfor _, sk := range a {\n\t\t\tadded[sk.name] = append(added[sk.name], sk)\n'),
    ('\tdefer u.mu.Unlock()\n\tby := map[string]*UserStat{}\n\tfor _, s := range u.servers {\n\t\tfor _, sk := range s.keys.list() {\n\t\t\tif sk.removed.Load() {\n\t\t\t\tcontinue\n\t\t\t}\n',
     '\tdefer u.mu.Unlock()\n\tby := map[string]*UserStat{}\n\tfor _, s := range u.servers {\n\t\tfor _, sk := range s.ring().list() {\n\t\t\tif sk.removed.Load() {\n\t\t\t\tcontinue\n\t\t\t}\n'),
    ('}\n\n// ---- Server ----\n\n// closeRemoved closes the sessions of keys removed, and their streams.\nfunc (s *Server) closeRemoved() int {\n',
     '}\n\n// ---- Server ----\n\nfunc (s *Server) ring() *keyring { return s.keys }\nfunc (s *Server) config() Config { return s.cfg }\n\n// closeRemoved closes the sessions of keys removed, and their streams.\nfunc (s *Server) closeRemoved() int {\n'),
])

patch('internal/update/update.go', [
    ('\t"strconv"\n\t"strings"\n\t"time"\n)\n\n// from is where the releases are, those of a program under the name of what it is of.\nvar from = "https://github.com/AFK-in-RL/"\n\n// author is the public half of the key that releases are signed with, in base64.\nvar author = "7tXwC482GPdghpxmsA3+QikhSb1YNlTJG3cONZZF/pc="\n\nconst (\n\tmostOfList    = 64 << 10\n',
     '\t"strconv"\n\t"strings"\n\t"time"\n\n\t"github.com/AFK-in-RL/tsubasa/version"\n)\n\n// from is where the releases are, those of a program under the name of what it is of.\n// Blank in custom Yamabiko fork builds so upstream AFK-in-RL/tsubasa binaries cannot\n// overwrite the custom TCP/TLS & Fake-TCP overlays; override via -ldflags for\n// self-hosted Yamabiko-signed releases.\nvar from = ""\n\n// author is the public half of the key that releases are signed with, in base64.\n// Blank in custom Yamabiko fork builds; override via -ldflags with a Yamabiko Ed25519 key.\nvar author = ""\n\n// Disabled reports whether self-update from remote releases is disabled in this build.\nfunc Disabled() bool { return from == "" || author == "" }\n\nfunc errDisabled() error {\n\treturn fmt.Errorf("custom fork build (%s): upstream AFK-in-RL/tsubasa -update is disabled to protect TCP/TLS & Fake-TCP overlays; upgrade with yamabiko-node-install.sh --upgrade", version.Version)\n}\n\nconst (\n\tmostOfList    = 64 << 10\n'),
    ('\n// Newest is the number of a program\'s newest release.\nfunc Newest(ctx context.Context, program string) (string, error) {\n\tat := from + set(program) + "/releases/latest" // which leads on to that of the release\n\tstays := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}\n',
     '\n// Newest is the number of a program\'s newest release.\nfunc Newest(ctx context.Context, program string) (string, error) {\n\tif Disabled() {\n\t\treturn "", errDisabled()\n\t}\n\tat := from + set(program) + "/releases/latest" // which leads on to that of the release\n\tstays := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}\n'),
    ('\n// Get gets those files of a release of a program that are to take the place of these.\nfunc (f Files) Get(ctx context.Context, program, release string) (err error) {\n\tctx, cancel := context.WithTimeout(ctx, mostOfTime)\n\tdefer cancel()\n\tat := from + set(program) + "/releases/download/v" + release + "/"\n',
     '\n// Get gets those files of a release of a program that are to take the place of these.\nfunc (f Files) Get(ctx context.Context, program, release string) (err error) {\n\tif Disabled() {\n\t\treturn errDisabled()\n\t}\n\tctx, cancel := context.WithTimeout(ctx, mostOfTime)\n\tdefer cancel()\n\tat := from + set(program) + "/releases/download/v" + release + "/"\n'),
])

patch('anew/anew.go', [
    ('\t\tSay(w, v, nil)\n\t})\n\tmux.HandleFunc("GET /v1/update", func(w http.ResponseWriter, q *http.Request) {\n\t\trelease, err := update.Newest(q.Context(), r.program)\n\t\tSay(w, map[string]any{"release": release, "newer": update.Newer(release, version.Version)}, err)\n\t})\n',
     '\t\tSay(w, v, nil)\n\t})\n\tmux.HandleFunc("GET /v1/update", func(w http.ResponseWriter, q *http.Request) {\n\t\tif update.Disabled() {\n\t\t\tSay(w, map[string]any{"release": "", "newer": false, "custom_build": true}, nil)\n\t\t\treturn\n\t\t}\n\t\trelease, err := update.Newest(q.Context(), r.program)\n\t\tSay(w, map[string]any{"release": release, "newer": update.Newer(release, version.Version)}, err)\n\t})\n'),
])

patch('cmd/tsubasa-tun/modeflags.go', [
    ('// peer measures by) are not here, so they draw no warning.\nvar (\n\tclientOnlyFlags = []string{"server", "calibrate", "pmtu", "paths", "keepalive", "hop", "metrics", "routes", "look-name", "server-ports", "renew-flows", "via"}\n\tserverOnlyFlags = []string{"listen", "streams", "tail-repair", "gateway", "multi", "idle", "look-site", "carry-listen", "carry-password", "max-rate", "client-to-client", "mesh", "out", "link", "firewall"}\n\n\t// Flags of the TCP channel that releases before 312 had: passed over, and the log says so.\n\tretiredFlags = []string{"tcp-listen", "tcp-cert", "tcp-key"}\n)\n\n// wrongModeFlags lists a warning for each flag set (on the command line or by\n',
     '// peer measures by) are not here, so they draw no warning.\nvar (\n\tclientOnlyFlags = []string{"server", "calibrate", "pmtu", "paths", "keepalive", "hop", "metrics", "routes", "look-name", "server-ports", "renew-flows", "via"}\n\tserverOnlyFlags = []string{"listen", "streams", "tail-repair", "gateway", "multi", "tcp-listen", "tcp-cert", "tcp-key", "tcp-masquerade", "faketcp-listen", "idle", "look-site", "carry-listen", "carry-password", "max-rate", "client-to-client", "mesh", "out", "link", "firewall"}\n\n\tretiredFlags []string\n)\n\n// wrongModeFlags lists a warning for each flag set (on the command line or by\n'),
])

patch('cmd/tsubasa-tun/main.go', [
    ('import (\n\t"bytes"\n\t"cmp"\n\t"context"\n\t"encoding/gob"\n\t"errors"\n\t"flag"\n',
     'import (\n\t"bytes"\n\t"cmp"\n\t"context"\n\t"crypto/tls"\n\t"encoding/gob"\n\t"errors"\n\t"flag"\n'),
    ('\t"os"\n\t"os/exec"\n\t"os/signal"\n\t"strings"\n\t"sync/atomic"\n\t"syscall"\n',
     '\t"os"\n\t"os/exec"\n\t"os/signal"\n\t"strconv"\n\t"strings"\n\t"sync/atomic"\n\t"syscall"\n'),
    ('\t"github.com/AFK-in-RL/tsubasa/metrics"\n\t"github.com/AFK-in-RL/tsubasa/netcfg"\n\t"github.com/AFK-in-RL/tsubasa/relay"\n\t"github.com/AFK-in-RL/tsubasa/subscribe"\n\t"github.com/AFK-in-RL/tsubasa/tun"\n\t"github.com/AFK-in-RL/tsubasa/version"\n)\n',
     '\t"github.com/AFK-in-RL/tsubasa/metrics"\n\t"github.com/AFK-in-RL/tsubasa/netcfg"\n\t"github.com/AFK-in-RL/tsubasa/relay"\n\t"github.com/AFK-in-RL/tsubasa/streamconn"\n\t"github.com/AFK-in-RL/tsubasa/subscribe"\n\t"github.com/AFK-in-RL/tsubasa/tun"\n\t"github.com/AFK-in-RL/tsubasa/version"\n)\n'),
    ('\tlookSite := flag.String("look-site", "", "server: "+"the real site, host:port, that who comes and is no client is carried to, so that whoever probes the port talks to that site: over UDP, as for HTTP/3, where he is sent at most three times what he sent, and over TCP where this server listens there too (-transport auto or faketcp). A site on this machine that would want the same port can listen on another and be given here. Empty: the site the clients\' looks ask for (-look-name, look-name in yamabiko), once one has, at port 443")\n\tobfsPrefix := flag.String("obfs-prefix", "", "what a datagram begins with under the obfuscation: none, or tls, as a TLS record does. Left out it is what suits the wire: nothing over UDP, and a TLS record\'s header under TCP headers. The other end reads either")\n',
     '\tlookSite := flag.String("look-site", "", "server: "+"the real site, host:port, that who comes and is no client is carried to, so that whoever probes the port talks to that site: over UDP, as for HTTP/3, where he is sent at most three times what he sent, and over TCP where this server listens there too (-transport auto or faketcp). A site on this machine that would want the same port can listen on another and be given here. Empty: the site the clients\' looks ask for (-look-name, look-name in yamabiko), once one has, at port 443")\n\tobfsPrefix := flag.String("obfs-prefix", "", "what a datagram begins with under the obfuscation: none, tls, quic, or dtls. Left out it is what suits the wire: nothing over UDP, and a TLS record\'s header under TCP headers. The other end reads any")\n'),
    ('\tcarryPassword := flag.String("carry-password", "", "server: the password of the chain\'s last hop (prefer TSUBASA_CARRY_PASSWORD). The chain\'s, and none of the server\'s own: a relay that held one of those could answer the server\'s clients in its place")\n\tvia := flag.String("via", "", "client: reach the server through a chain of relays that carries the session: the address(es) of the chain\'s first relay, comma-separated for failover, in place of -server. The session is with the server at the chain\'s end (its -carry-listen), under -password, and no relay reads it or passes for the client. What is set for the wire (-fec, -obfs, -look, -transport, -paths, -window, -cc) is then for the hop to the first relay, under -via-password")\n',
     '\tcarryPassword := flag.String("carry-password", "", "server: the password of the chain\'s last hop (prefer TSUBASA_CARRY_PASSWORD). The chain\'s, and none of the server\'s own: a relay that held one of those could answer the server\'s clients in its place")\n\ttcpListen := flag.String("tcp-listen", "", "server: also accept the TCP/TLS stream transport here (e.g. :443) — the UDP-blocked fallback for iOS/Android, sharing one TUN (implies -multi)")\n\ttcpCert := flag.String("tcp-cert", "", "server: PEM certificate for the TCP listener (with -tcp-key enables TLS; omit for plain TCP or Chrome TLS 1.3 mimicry with -look)")\n\ttcpKey := flag.String("tcp-key", "", "server: PEM private key for the TCP listener")\n\ttcpMasquerade := flag.String("tcp-masquerade", "", "server: reverse-proxy non-tsubasa TCP/TLS probes to this URL (e.g. https://news.ycombinator.com/)")\n\tfaketcpListen := flag.String("faketcp-listen", "", "server: also accept fake-TCP flows here (e.g. :443 or :15400-15463), sharing one TUN with UDP and optional -tcp-listen (implies -multi; must not overlap -tcp-listen port)")\n\tvia := flag.String("via", "", "client: reach the server through a chain of relays that carries the session: the address(es) of the chain\'s first relay, comma-separated for failover, in place of -server. The session is with the server at the chain\'s end (its -carry-listen), under -password, and no relay reads it or passes for the client. What is set for the wire (-fec, -obfs, -look, -transport, -paths, -window, -cc) is then for the hop to the first relay, under -via-password")\n'),
    ('\t\t}\n\t}\n\n\tif err := validateTransportFlags(*mode, *transport); err != nil {\n\t\tanew.Fatalf("tsubasa-tun: %v", err)\n\t}\n\tfor _, w := range wrongModeFlags(flag.CommandLine, *mode) {\n\t\tlog.Printf("tsubasa-tun: %s", w)\n',
     '\t\t}\n\t}\n\n\tif err := validateTransportFlags(*mode, *transport, *listen, *tcpListen); err != nil {\n\t\tanew.Fatalf("tsubasa-tun: %v", err)\n\t}\n\tif err := validateFakeTCPListenFlags(*mode, *transport, *tcpListen, *faketcpListen); err != nil {\n\t\tanew.Fatalf("tsubasa-tun: %v", err)\n\t}\n\tif *mode == "server" && (*tcpCert != "") != (*tcpKey != "") {\n\t\tanew.Fatalf("tsubasa-tun: -tcp-cert and -tcp-key must be set together")\n\t}\n\tfor _, w := range wrongModeFlags(flag.CommandLine, *mode) {\n\t\tlog.Printf("tsubasa-tun: %s", w)\n'),
    ('\t\tcfg.ClientToClient = *clientToClient\n\t\tcfg.NoTailRepair = !*tailRepair\n\t\tcfg.LookTarget = *lookSite\n\t\tif cfg.MaxRate, err = relay.ParseRate(*maxRate); err != nil {\n\t\t\tanew.Fatalf("tsubasa-tun: -max-rate: %v", err)\n\t\t}\n',
     '\t\tcfg.ClientToClient = *clientToClient\n\t\tcfg.NoTailRepair = !*tailRepair\n\t\tcfg.LookTarget = *lookSite\n\t\tcfg.TCPMasquerade = *tcpMasquerade\n\t\tif cfg.MaxRate, err = relay.ParseRate(*maxRate); err != nil {\n\t\t\tanew.Fatalf("tsubasa-tun: -max-rate: %v", err)\n\t\t}\n'),
    ('\t}\n\tif err := cfg.Validate(); err != nil {\n\t\tanew.Fatalf("tsubasa-tun: %v", err)\n\t}\n\t// A chain that carries sessions: its last hop, at a server; its first, at\n\t// a client.\n',
     '\t}\n\tif err := cfg.Validate(); err != nil {\n\t\tanew.Fatalf("tsubasa-tun: %v", err)\n\t}\n\tif *mode == "server" && *faketcpListen != "" {\n\t\tftCfg := cfg\n\t\tftCfg.Transport = "faketcp"\n\t\tif err := ftCfg.Validate(); err != nil {\n\t\t\tanew.Fatalf("tsubasa-tun: -faketcp-listen: %v", err)\n\t\t}\n\t}\n\t// A chain that carries sessions: its last hop, at a server; its first, at\n\t// a client.\n'),
    ('\t\tif *carryListen != "" {\n\t\t\tif err := relay.CanListen(*carryListen); err != nil {\n\t\t\t\tanew.Fatalf("tsubasa-tun: -carry-listen: %v", err)\n\t\t\t}\n\t\t}\n\t\tif *controlAddr != "" {\n',
     '\t\tif *carryListen != "" {\n\t\t\tif err := relay.CanListen(*carryListen); err != nil {\n\t\t\t\tanew.Fatalf("tsubasa-tun: -carry-listen: %v", err)\n\t\t\t}\n\t\t}\n\t\tif *faketcpListen != "" {\n\t\t\tif err := relay.CanListen(*faketcpListen); err != nil {\n\t\t\t\tanew.Fatalf("tsubasa-tun: -faketcp-listen: %v", err)\n\t\t\t}\n\t\t}\n\t\tif *tcpListen != "" {\n\t\t\tif _, err := net.ResolveTCPAddr("tcp", *tcpListen); err != nil {\n\t\t\t\tanew.Fatalf("tsubasa-tun: -tcp-listen: %v", err)\n\t\t\t}\n\t\t\tif *tcpCert != "" {\n\t\t\t\tif _, err := streamconn.ServerTLSConfigFiles(*tcpCert, *tcpKey); err != nil {\n\t\t\t\t\tanew.Fatalf("tsubasa-tun: TCP TLS: %v", err)\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t\tif *controlAddr != "" {\n'),
    ('\t\terr := runTunServer(ctx, dev, cfg, tunServerOptions{\n\t\t\tlisten: *listen, transport: *transport, idle: *idle, gateway: *gateway, firewall: *firewall,\n\t\t\ttunSubnet: tunSubnet, multi: *multi,\n\t\t\tbegins: func(srv *relay.Server) {\n\t\t\t\tif goesOn {\n\t\t\t\t\tlog.Printf("tsubasa-tun server: goes on with %d connection(s) that clients have open, and %d socket(s) of theirs", len(held.Conns), len(socks))\n',
     '\t\terr := runTunServer(ctx, dev, cfg, tunServerOptions{\n\t\t\tlisten: *listen, transport: *transport, idle: *idle, gateway: *gateway, firewall: *firewall,\n\t\t\ttunSubnet: tunSubnet, multi: *multi,\n\t\t\ttcpListen: *tcpListen, tcpCert: *tcpCert, tcpKey: *tcpKey, faketcpListen: *faketcpListen,\n\t\t\tbegins: func(srv *relay.Server) {\n\t\t\t\tif goesOn {\n\t\t\t\t\tlog.Printf("tsubasa-tun server: goes on with %d connection(s) that clients have open, and %d socket(s) of theirs", len(held.Conns), len(socks))\n'),
    ('\tlisten, transport, tunSubnet string\n\tidle                         time.Duration\n\tgateway, multi, firewall     bool\n\tbegins                       func(*relay.Server) // told of it before it runs\n}\n\nfunc runTunServer(ctx context.Context, dev *tun.Device, cfg relay.Config, opts tunServerOptions) error {\n',
     '\tlisten, transport, tunSubnet string\n\tidle                         time.Duration\n\tgateway, multi, firewall     bool\n\ttcpListen, tcpCert, tcpKey   string\n\tfaketcpListen                string\n\tbegins                       func(*relay.Server) // told of it before it runs\n}\n\nfunc listenTCPStream(addr, certFile, keyFile string) (net.Listener, *tls.Config, error) {\n\tvar tlsConf *tls.Config\n\tif certFile != "" {\n\t\tvar err error\n\t\ttlsConf, err = streamconn.ServerTLSConfigFiles(certFile, keyFile)\n\t\tif err != nil {\n\t\t\treturn nil, nil, fmt.Errorf("TCP TLS: %w", err)\n\t\t}\n\t}\n\tln, err := net.Listen("tcp", addr)\n\tif err != nil {\n\t\treturn nil, nil, err\n\t}\n\treturn ln, tlsConf, nil\n}\n\nfunc runTunServer(ctx context.Context, dev *tun.Device, cfg relay.Config, opts tunServerOptions) error {\n'),
    ('\t\t\tdefer netcfg.ShortWay(dev.Name())()\n\t\t}\n\t}\n\tif !cfg.ClientToClient && (opts.multi || opts.transport == "auto") {\n\t\tlog.Print("tsubasa-tun: clients of this server are kept apart; -client-to-client lets them reach each other")\n\t}\n\tconn, err := relay.ListenWire(opts.listen, opts.transport, false)\n\tif err != nil {\n',
     '\t\t\tdefer netcfg.ShortWay(dev.Name())()\n\t\t}\n\t}\n\tif !cfg.ClientToClient && (opts.multi || opts.tcpListen != "" || opts.faketcpListen != "" || opts.transport == "auto") {\n\t\tlog.Print("tsubasa-tun: clients of this server are kept apart; -client-to-client lets them reach each other")\n\t}\n\tif opts.tcpListen != "" {\n\t\ttcpLn, tlsConf, err := listenTCPStream(opts.tcpListen, opts.tcpCert, opts.tcpKey)\n\t\tif err != nil {\n\t\t\treturn fmt.Errorf("TCP listen: %w", err)\n\t\t}\n\t\tdefer tcpLn.Close()\n\t\tstrCfg := cfg\n\t\tif tlsConf != nil {\n\t\t\t// Raw TCP listener with StreamTLS: StreamServer auto-detects Chrome 159\n\t\t\t// look=tls first, then upgrades non-look connections via tls.Server ->\n\t\t\t// standard TCP/TLS + TCPMasquerade on the same port.\n\t\t\tstrCfg.StreamTLS = tlsConf\n\t\t\tstrCfg.Look = ""\n\t\t}\n\t\tif opts.faketcpListen != "" {\n\t\t\tudpConn, err := relay.ListenPorts(opts.listen, false)\n\t\t\tif err != nil {\n\t\t\t\treturn fmt.Errorf("UDP listen: %w", err)\n\t\t\t}\n\t\t\tdefer udpConn.Close()\n\t\t\tif opts.firewall {\n\t\t\t\tdefer relay.SetupHost(udpConn, &cfg)()\n\t\t\t}\n\t\t\tftConn, err := relay.ListenFakeTCP(opts.faketcpListen)\n\t\t\tif err != nil {\n\t\t\t\treturn fmt.Errorf("fake-TCP listen: %w", err)\n\t\t\t}\n\t\t\tdefer ftConn.Close()\n\t\t\tlog.Printf("tsubasa-tun triple server: UDP %s + TCP %s (tls=%v masquerade=%q) + fake-TCP %s | %s -> kernel | gateway=%v",\n\t\t\t\topts.listen, opts.tcpListen, opts.tcpCert != "", cfg.TCPMasquerade, opts.faketcpListen, dev.Name(), opts.gateway)\n\t\t\treturn relay.RunTripleTunServerWith(ctx, udpConn, tcpLn, ftConn, dev, cfg, opts.begins, strCfg)\n\t\t}\n\t\twire, err := relay.ListenWire(opts.listen, opts.transport, false)\n\t\tif err != nil {\n\t\t\treturn fmt.Errorf("listen (%s): %w", opts.transport, err)\n\t\t}\n\t\tdefer wire.Close()\n\t\tif opts.firewall {\n\t\t\tdefer relay.SetupHost(wire, &cfg)()\n\t\t}\n\t\tlog.Printf("tsubasa-tun dual server [%s]: %s + TCP %s (tls=%v masquerade=%q) | %s -> kernel | gateway=%v",\n\t\t\topts.transport, wire.LocalAddr(), opts.tcpListen, opts.tcpCert != "", cfg.TCPMasquerade, dev.Name(), opts.gateway)\n\t\treturn relay.RunDualTunServerWith(ctx, wire, tcpLn, dev, cfg, opts.begins, strCfg)\n\t}\n\tif opts.faketcpListen != "" {\n\t\tudpConn, err := relay.ListenPorts(opts.listen, false)\n\t\tif err != nil {\n\t\t\treturn fmt.Errorf("UDP listen: %w", err)\n\t\t}\n\t\tdefer udpConn.Close()\n\t\tif opts.firewall {\n\t\t\tdefer relay.SetupHost(udpConn, &cfg)()\n\t\t}\n\t\tftConn, err := relay.ListenFakeTCP(opts.faketcpListen)\n\t\tif err != nil {\n\t\t\treturn fmt.Errorf("fake-TCP listen: %w", err)\n\t\t}\n\t\tdefer ftConn.Close()\n\t\tlog.Printf("tsubasa-tun server [udp+faketcp]: UDP %s + fake-TCP %s | %s -> kernel | gateway=%v",\n\t\t\topts.listen, opts.faketcpListen, dev.Name(), opts.gateway)\n\t\treturn relay.RunDualUDPFakeTCPServerWith(ctx, udpConn, ftConn, dev, cfg, opts.begins)\n\t}\n\tconn, err := relay.ListenWire(opts.listen, opts.transport, false)\n\tif err != nil {\n'),
    ('\treturn srv.Run(ctx)\n}\n\nfunc validateTransportFlags(mode, transport string) error {\n\tif mode != "client" && mode != "server" {\n\t\treturn fmt.Errorf("-mode must be client or server")\n\t}\n',
     '\treturn srv.Run(ctx)\n}\n\nfunc validateTransportFlags(mode, transport, listen, tcpListen string) error {\n\tif mode != "client" && mode != "server" {\n\t\treturn fmt.Errorf("-mode must be client or server")\n\t}\n'),
    ('\tcase "udp", "faketcp", "auto":\n\tdefault:\n\t\treturn fmt.Errorf("invalid -transport %q (want udp, faketcp, or auto)", transport)\n\t}\n\treturn nil\n}\n',
     '\tcase "udp", "faketcp", "auto":\n\tdefault:\n\t\treturn fmt.Errorf("invalid -transport %q (want udp, faketcp, or auto)", transport)\n\t}\n\tif mode == "server" && tcpListen != "" && (transport == "auto" || transport == "faketcp") {\n\t\tlo, hi, err := parsePortRange(listen, "-listen")\n\t\tif err == nil {\n\t\t\tif _, tcpPortStr, serr := net.SplitHostPort(tcpListen); serr == nil {\n\t\t\t\tif tcpPort, perr := net.LookupPort("tcp", tcpPortStr); perr == nil && tcpPort >= lo && tcpPort <= hi {\n\t\t\t\t\treturn fmt.Errorf("-tcp-listen %q overlaps -listen %q under -transport %s (fake-TCP and TCP/TLS stream listener must use distinct TCP ports)", tcpListen, listen, transport)\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t}\n\treturn nil\n}\n\nfunc parsePortRange(addr, flagName string) (first, last int, err error) {\n\thost, ports, err := net.SplitHostPort(addr)\n\tif err != nil {\n\t\treturn 0, 0, fmt.Errorf("invalid %s %q: %w", flagName, addr, err)\n\t}\n\tif host != "" {\n\t\tif _, perr := netip.ParseAddr(host); perr != nil {\n\t\t\treturn 0, 0, fmt.Errorf("invalid %s %q: %w", flagName, addr, perr)\n\t\t}\n\t}\n\tif a, b, ranged := strings.Cut(ports, "-"); ranged {\n\t\tfirst, err1 := strconv.Atoi(a)\n\t\tlast, err2 := strconv.Atoi(b)\n\t\tif err1 != nil || err2 != nil || first < 1 || last > 65535 || first > last {\n\t\t\treturn 0, 0, fmt.Errorf("invalid %s %q: port range must be FIRST-LAST within 1..65535", flagName, addr)\n\t\t}\n\t\tif last-first+1 > 64 {\n\t\t\treturn 0, 0, fmt.Errorf("invalid %s %q: %d ports exceeds maximum of 64", flagName, addr, last-first+1)\n\t\t}\n\t\treturn first, last, nil\n\t}\n\tp, err := strconv.Atoi(ports)\n\tif err != nil || p < 1 || p > 65535 {\n\t\treturn 0, 0, fmt.Errorf("invalid %s %q: port must be in 1..65535", flagName, addr)\n\t}\n\treturn p, p, nil\n}\n\nfunc validateFakeTCPListenFlags(mode, transport, tcpListen, faketcpListen string) error {\n\tif mode != "server" || faketcpListen == "" {\n\t\treturn nil\n\t}\n\tif transport != "udp" {\n\t\treturn fmt.Errorf("-transport %s cannot be combined with -faketcp-listen (use -transport udp with -faketcp-listen, or omit -faketcp-listen for -transport %s)", transport, transport)\n\t}\n\tftFirst, ftLast, err := parsePortRange(faketcpListen, "-faketcp-listen")\n\tif err != nil {\n\t\treturn err\n\t}\n\tif tcpListen != "" {\n\t\t_, tcpPortStr, err := net.SplitHostPort(tcpListen)\n\t\tif err == nil {\n\t\t\tif tcpPort, perr := net.LookupPort("tcp", tcpPortStr); perr == nil && tcpPort >= ftFirst && tcpPort <= ftLast {\n\t\t\t\treturn fmt.Errorf("-faketcp-listen %q overlaps -tcp-listen %q (fake-TCP listener and TCP/TLS stream listener must use distinct TCP port(s))", faketcpListen, tcpListen)\n\t\t\t}\n\t\t}\n\t}\n\treturn nil\n}\n'),
])

print("Yamabiko 314.03-yamabiko (pure upstream v314.03 + triple-stack overlay + update guard) patches applied cleanly.")
PY

    # 低内存 VPS 编译保护 (避免 512M 内存机编译 OOM；临时 swap 位于 0700 私有 mktemp 目录)
    local ram_mb swap_mb build_env=()
    ram_mb="$(get_ram_mb)"
    swap_mb="$(get_swap_mb)"
    if (( ram_mb < 1024 )); then
        info "检测到低内存环境 (${ram_mb} MiB RAM, ${swap_mb} MiB Swap)，启用低内存编译模式..."
        build_env+=(GOMAXPROCS=1 GOGC=50)
        if (( ram_mb + swap_mb < 1024 )); then
            TEMP_SWAP_FILE="${WORK_TMP_DIR}/build-swap"
            if (umask 077 && (fallocate -l 768M "${TEMP_SWAP_FILE}" 2>/dev/null || dd if=/dev/zero of="${TEMP_SWAP_FILE}" bs=1M count=768 status=none)) \
               && chmod 600 "${TEMP_SWAP_FILE}" \
               && mkswap "${TEMP_SWAP_FILE}" >/dev/null 2>&1 \
               && swapon "${TEMP_SWAP_FILE}" 2>/dev/null; then
                info "已临时挂载 768 MiB 编译交换空间 (编译结束后自动释放)"
            else
                rm -f "${TEMP_SWAP_FILE}" 2>/dev/null || true
                TEMP_SWAP_FILE=""
            fi
        fi
    fi

    info "开始编译 tsubasa-tun (${BUILD_VERSION})..."
    (
        cd "${BUILD_TMP_DIR}/src"
        env ${build_env[@]+"${build_env[@]}"} CGO_ENABLED=0 GOTOOLCHAIN=local \
            go build -trimpath \
            -ldflags "-s -w -X github.com/AFK-in-RL/tsubasa/version.Version=${BUILD_VERSION}" \
            -o "${BUILD_TMP_DIR}/tsubasa-tun" ./cmd/tsubasa-tun
    )

    if [[ "${ACTION}" == "upgrade" ]]; then
        check_protocol_upgrade_guardrail "post" "${BUILD_TMP_DIR}/tsubasa-tun"
    fi

    if [[ -f "${BIN_PATH}" ]]; then
        cp -a "${BIN_PATH}" "${BIN_PATH}.bak"
    fi
    install -m 0755 "${BUILD_TMP_DIR}/tsubasa-tun" "${BIN_PATH}"
    install_upstream_docs "${BUILD_TMP_DIR}/src"
    ok "编译并安装完成: $("${BIN_PATH}" -version)"
}

# ---------- 4. 内核网络调优 (不降级现有高参数) ----------
configure_sysctl() {
    info "优化内核网络参数 (IP 转发 / BBR / fq / 64MB UDP 缓冲 / conntrack)..."
    modprobe nf_conntrack 2>/dev/null || true
    local cur_rmem cur_wmem cur_rdef cur_wdef cur_backlog cur_conntrack
    local target_max=67108864 target_def=1048576 target_backlog=16384 target_conntrack=32768
    cur_rmem="$(sysctl -n net.core.rmem_max 2>/dev/null || echo 0)"
    cur_wmem="$(sysctl -n net.core.wmem_max 2>/dev/null || echo 0)"
    cur_rdef="$(sysctl -n net.core.rmem_default 2>/dev/null || echo 0)"
    cur_wdef="$(sysctl -n net.core.wmem_default 2>/dev/null || echo 0)"
    cur_backlog="$(sysctl -n net.core.netdev_max_backlog 2>/dev/null || echo 0)"
    cur_conntrack="$(sysctl -n net.netfilter.nf_conntrack_max 2>/dev/null || echo "")"

    {
        echo "# Managed by yamabiko-node-install.sh"
        echo "net.ipv4.ip_forward = 1"

        modprobe tcp_bbr 2>/dev/null || true
        if sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr; then
            echo "net.core.default_qdisc = fq"
            echo "net.ipv4.tcp_congestion_control = bbr"
        fi

        if (( cur_rmem < target_max )); then echo "net.core.rmem_max = ${target_max}"; fi
        if (( cur_wmem < target_max )); then echo "net.core.wmem_max = ${target_max}"; fi
        if (( cur_rdef < target_def )); then echo "net.core.rmem_default = ${target_def}"; fi
        if (( cur_wdef < target_def )); then echo "net.core.wmem_default = ${target_def}"; fi
        if (( cur_backlog < target_backlog )); then echo "net.core.netdev_max_backlog = ${target_backlog}"; fi
        if [[ "${cur_conntrack}" =~ ^[0-9]+$ ]] && (( cur_conntrack < target_conntrack )); then
            echo "net.netfilter.nf_conntrack_max = ${target_conntrack}"
        fi
    } > "${SYSCTL_FILE}"

    sysctl -p "${SYSCTL_FILE}" >/dev/null 2>&1 || warn "部分 sysctl 参数受宿主机内核限制未生效，已跳过"

    if [[ -n "${WAN_IF}" ]] && command -v tc >/dev/null 2>&1 && sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr; then
        tc qdisc replace dev "${WAN_IF}" root fq 2>/dev/null || true
    fi

    local cur_qdisc="?"
    if [[ -n "${WAN_IF}" ]] && command -v tc >/dev/null 2>&1; then
        cur_qdisc="$(tc qdisc show dev "${WAN_IF}" 2>/dev/null | awk 'NR==1 {print $2}' || echo '?')"
    fi
    ok "内核参数就绪 (ip_forward=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo '?'), cc=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo '?'), qdisc=${cur_qdisc}, rmem_max=$(sysctl -n net.core.rmem_max 2>/dev/null || echo '?'), backlog=$(sysctl -n net.core.netdev_max_backlog 2>/dev/null || echo '?'), conntrack=$(sysctl -n net.netfilter.nf_conntrack_max 2>/dev/null || echo 'n/a'))"
}

# ---------- 5. 配置 TLS 证书 (自定义证书 / Let's Encrypt / 默认自签 ECDSA P-256) ----------
setup_tls_cert() {
    if [[ "${LOOK}" == "quic" ]]; then
        SELF_SIGNED_CERT="0"
        CERT_PATH=""
        KEY_PATH=""
        ok "已启用 --look quic (${LOOK_SITE})，跳过本地 TLS 证书生成（TCP 回落直接模拟 ${LOOK_SITE} TLS 1.3 握手）"
        return
    fi

    if [[ -n "${CERT_PATH}" && -n "${KEY_PATH}" ]]; then
        SELF_SIGNED_CERT="0"
        ok "复用已有 TLS 证书: ${CERT_PATH}"
        return
    fi

    if [[ -n "${DOMAIN}" ]]; then
        validate_domain "${DOMAIN}" || die "无效域名: ${DOMAIN}"
        local le_cert="/etc/letsencrypt/live/${DOMAIN}/fullchain.pem"
        local le_key="/etc/letsencrypt/live/${DOMAIN}/privkey.pem"

        if [[ -f "${le_cert}" && -f "${le_key}" ]]; then
            ok "检测到域名 ${DOMAIN} 已有 Let's Encrypt 证书，直接复用"
        else
            info "通过 Certbot 为 ${DOMAIN} 申请 TLS 证书 (需要 TCP 80 端口空闲且 DNS A 记录已生效)..."
            if ss -H -tlnp 2>/dev/null | awk '{print $4}' | grep -qE '(:|\.)80$'; then
                warn "检测到 TCP 80 端口当前已被占用，若 Certbot standalone 签发失败，请改用 --cert/--key 复用现有证书"
            fi
            certbot certonly --standalone -d "${DOMAIN}" \
                --non-interactive --agree-tos --register-unsafely-without-email
            ok "证书签发成功: ${le_cert}"
        fi

        CERT_PATH="${le_cert}"
        KEY_PATH="${le_key}"
        SELF_SIGNED_CERT="0"

        install -d -m 0755 "$(dirname "${CERTBOT_HOOK}")"
        cat > "${CERTBOT_HOOK}" <<'EOF'
#!/usr/bin/env bash
systemctl restart tsubasa-tun.service 2>/dev/null || true
EOF
        chmod 0755 "${CERTBOT_HOOK}"
        return
    fi

    # 默认：0700 目录 + umask 077 无竞态创建自签 ECDSA P-256 证书
    local cert_cn="${CUSTOM_SNI:-${DEFAULT_SNI}}"
    install -d -m 0700 "${CONF_DIR}" "${TLS_DIR}"
    if [[ -s "${DEFAULT_TLS_CERT}" && -s "${DEFAULT_TLS_KEY}" && "${CUSTOM_SNI_EXPLICIT}" != "1" ]]; then
        chmod 0600 "${DEFAULT_TLS_KEY}"
        ok "检测到已有自签 TLS 证书，直接复用: ${DEFAULT_TLS_CERT}"
    else
        info "生成自签 ECDSA P-256 证书 (CN=${cert_cn}) 以启用 TCP :${TCP_PORT} 自动识别 (look=tls / TCP-TLS / HTTPS 伪装)..."
        (
            umask 077
            if ! openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
                -sha256 -nodes -days 3650 \
                -subj "/CN=${cert_cn}" \
                -keyout "${DEFAULT_TLS_KEY}" \
                -out "${DEFAULT_TLS_CERT}" >/dev/null 2>&1; then
                openssl ecparam -name prime256v1 -genkey -noout -out "${DEFAULT_TLS_KEY}"
                openssl req -new -x509 -sha256 -key "${DEFAULT_TLS_KEY}" \
                    -out "${DEFAULT_TLS_CERT}" -days 3650 -subj "/CN=${cert_cn}" >/dev/null 2>&1
            fi
        )
        chmod 0644 "${DEFAULT_TLS_CERT}"
        chmod 0600 "${DEFAULT_TLS_KEY}"
        ok "自签 ECDSA P-256 证书已生成 (CN=${cert_cn}): ${DEFAULT_TLS_CERT}"
    fi
    CERT_PATH="${DEFAULT_TLS_CERT}"
    KEY_PATH="${DEFAULT_TLS_KEY}"
    SELF_SIGNED_CERT="1"
}

# ---------- 6. 检查端口冲突 ----------
check_port_conflicts() {
    if ss -H -ulnp 2>/dev/null | grep -E "(:|\])${PORT}[[:space:]]" | grep -vq "tsubasa-tun"; then
        warn "UDP :${PORT} 似乎已被其他进程监听，请确认是否存在冲突 (可用 --port 修改)"
    fi
    if ss -H -tlnp 2>/dev/null | grep -E "(:|\])${TCP_PORT}[[:space:]]" | grep -vq "tsubasa-tun"; then
        warn "TCP :${TCP_PORT} 似乎已被其他进程监听，请确认是否存在冲突 (可用 --tcp-port 修改)"
    fi
    if [[ -n "${FAKETCP_PORT}" ]]; then
        local ft_lo="${FAKETCP_PORT%-*}" ft_hi="${FAKETCP_PORT#*-}" ft_p
        for (( ft_p = 10#${ft_lo}; ft_p <= 10#${ft_hi}; ft_p++ )); do
            if ss -H -tlnp 2>/dev/null | grep -E "(:|\])${ft_p}[[:space:]]" | grep -vq "tsubasa-tun"; then
                warn "Fake-TCP 端口 TCP :${ft_p} 似乎已被其他进程监听，请确认是否存在冲突 (可用 --faketcp-port 修改)"
                break
            fi
        done
    fi
}

configure_low_ram_swap() {
    local ram_mb="$1"
    local swap_mb avail_mb cur_zram_bytes=0

    install -d -m 0700 "${CONF_DIR}"

    # 先确保低优先级 1 GiB 磁盘 /swapfile 就绪 (pri=-2)，再调整 zram，避免 swapoff 迁移页时触发 OOM
    swap_mb="$(get_swap_mb)"
    if (( swap_mb < 512 )) && [[ ! -f /swapfile ]]; then
        avail_mb="$(df -Pm / 2>/dev/null | awk 'NR==2{print $4}' || echo 0)"
        if [[ "${avail_mb}" =~ ^[0-9]+$ ]] && (( avail_mb >= 2048 )); then
            if (umask 077 && (fallocate -l 1G /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=1024 status=none)) \
               && chmod 600 /swapfile \
               && mkswap /swapfile >/dev/null 2>&1 \
               && swapon -p -2 /swapfile 2>/dev/null; then
                grep -q '^/swapfile ' /etc/fstab 2>/dev/null || echo '/swapfile none swap sw,pri=-2 0 0' >> /etc/fstab
                printf '# Managed by yamabiko-node-install.sh\nvm.swappiness=10\nvm.page-cluster=0\n' > "${SWAP_SYSCTL_FILE}"
                sysctl -p "${SWAP_SYSCTL_FILE}" >/dev/null 2>&1 || true
                (umask 077 && printf 'created-by=install-node.sh\n' > "${SWAP_MARKER_FILE}")
                ok "已挂载 1 GiB 兜底 /swapfile (pri=-2) 防 OOM"
            else
                rm -f /swapfile 2>/dev/null || true
            fi
        fi
    fi

    # 挂载/收紧受限 128 MiB LZ4 zram (物理内存硬封顶 96 MiB)
    if modprobe zram num_devices=1 2>/dev/null; then
        cat > "${ZRAM_SCRIPT}" <<'ZEOF'
#!/usr/bin/env bash
set -euo pipefail
modprobe zram num_devices=1
if ! swapon --show | grep -q '/dev/zram0'; then
    echo 1 > /sys/block/zram0/reset 2>/dev/null || true
    echo lz4 > /sys/block/zram0/comp_algorithm 2>/dev/null || true
    echo 128M > /sys/block/zram0/disksize
    echo 96M > /sys/block/zram0/mem_limit 2>/dev/null || true
    mkswap /dev/zram0 >/dev/null
    swapon -p 100 /dev/zram0
fi
ZEOF
        chmod 0755 "${ZRAM_SCRIPT}"
        cat > "${ZRAM_SERVICE}" <<EOF
[Unit]
Description=LZ4 ZRAM compressed RAM swap for Yamabiko
DefaultDependencies=no
Before=swap.target
After=local-fs.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${ZRAM_SCRIPT}

[Install]
WantedBy=swap.target
EOF
        chmod 0644 "${ZRAM_SERVICE}"
        systemctl daemon-reload 2>/dev/null || true
        systemctl enable yamabiko-zram.service >/dev/null 2>&1 || true

        if swapon --show 2>/dev/null | grep -q '/dev/zram0'; then
            cur_zram_bytes="$(cat /sys/block/zram0/disksize 2>/dev/null || echo 0)"
            if [[ "${cur_zram_bytes}" =~ ^[0-9]+$ ]] && (( cur_zram_bytes > 134217728 )); then
                info "检测到旧版超大 zram0 ($(( cur_zram_bytes / 1048576 )) MiB)，收紧为 128 MiB (物理上限 96 MiB) 防测速 OOM..."
                if swapoff /dev/zram0 2>/dev/null && "${ZRAM_SCRIPT}" >/dev/null 2>&1; then
                    ok "已将 /dev/zram0 收紧为 128 MiB LZ4 zram (物理上限 96 MiB, pri=100)"
                else
                    echo 96M > /sys/block/zram0/mem_limit 2>/dev/null || true
                    warn "在线卸载旧 zram0 失败，已直接施加 96M mem_limit 封顶，重启后将按 128M/96M 生效"
                fi
            else
                echo 96M > /sys/block/zram0/mem_limit 2>/dev/null || true
            fi
        elif "${ZRAM_SCRIPT}" >/dev/null 2>&1; then
            ok "检测到小内存 VPS (${ram_mb} MiB RAM)，已启用 128 MiB LZ4 zram (物理上限 96 MiB, pri=100)"
        fi
    fi
}

# ---------- 7. 写入配置与 systemd 服务 ----------
configure_services() {
    install -d -m 0700 "${CONF_DIR}"

    # 密钥决策：优先 --psk / TSUBASA_PSK -> 已有密钥 (除非 --reset-psk) -> 随机生成 32 位
    local psk=""
    if [[ -n "${CUSTOM_PSK}" ]]; then
        psk="${CUSTOM_PSK}"
    elif [[ "${RESET_PSK}" != "1" && -f "${ENV_FILE}" ]]; then
        psk="$(read_env_var TSUBASA_PASSWORD)"
        if [[ -n "${psk}" ]]; then
            info "保留已有连接密钥 (如需更换请传 --reset-psk 或设置 TSUBASA_PSK)"
        fi
    fi
    if [[ -z "${psk}" ]]; then
        psk="$(python3 -c 'import secrets, string; a = string.ascii_letters + string.digits; print("".join(secrets.choice(a) for _ in range(32)))')"
    fi
    validate_psk "${psk}" || die "连接密钥包含非法字符，已拒绝写入配置"

    # 节点备注名决策
    local final_name="${NODE_NAME}"
    if [[ -z "${final_name}" && -f "${ENV_FILE}" ]]; then
        final_name="$(read_env_var YAMABIKO_NODE_NAME)"
    fi
    if [[ -z "${final_name}" ]]; then
        final_name="$(detect_default_node_name)"
    fi
    final_name="$(sanitize_name "${final_name}")"

    # 组装严格校验的服务端启动参数数组 (直接写入 systemd ExecStart，不经过 /bin/sh 词法展开)
    setup_mesh_dir "${final_name}"

    local bin_help=""
    bin_help="$("${BIN_PATH}" -h 2>&1 || true)"
    local -a flag_args=(
        -mode server
        -listen ":${PORT}"
        -tcp-listen ":${TCP_PORT}"
    )
    if [[ -n "${FAKETCP_PORT}" ]]; then
        if printf '%s' "${bin_help}" | grep -q -- '-faketcp-listen'; then
            flag_args+=(-faketcp-listen ":${FAKETCP_PORT}")
        else
            die "当前 tsubasa-tun 二进制不支持 -faketcp-listen，请升级或重新编译"
        fi
    fi

    local sni_val=""
    if [[ "${LOOK}" == "quic" ]]; then
        if ! printf '%s' "${bin_help}" | grep -q -- '-look-site'; then
            die "当前 tsubasa-tun 二进制不支持 -look / -look-site，请升级或重新编译"
        fi
        flag_args+=(-tun-addr "${TUN_ADDR}" -gateway -multi -streams -fec -look quic -look-site "${LOOK_SITE}")
        sni_val="${LOOK_SITE%:*}"
    else
        flag_args+=(-tcp-cert "${CERT_PATH}" -tcp-key "${KEY_PATH}")
        if [[ -n "${TCP_MASQUERADE}" ]] && printf '%s' "${bin_help}" | grep -q -- '-tcp-masquerade'; then
            flag_args+=(-tcp-masquerade "${TCP_MASQUERADE}")
        fi
        # v313.05 服务端自动识别客户端伪装（纯流 / -obfs / -look quic / Fake-TCP TLS 同端口共存）
        flag_args+=(-tun-addr "${TUN_ADDR}" -gateway -multi -streams -fec)
        if [[ -n "${LOOK_SITE}" ]] && printf '%s' "${bin_help}" | grep -q -- '-look-site'; then
            flag_args+=(-look-site "${LOOK_SITE}")
        fi
        # 自签证书保持 SNI 为空，仅使用 --domain 或自定义 --cert 时写入真实 SNI
        if [[ "${SELF_SIGNED_CERT}" != "1" ]]; then
            sni_val="${DOMAIN}"
            if [[ -z "${sni_val}" && -n "${CERT_PATH}" ]]; then
                sni_val="$(openssl x509 -in "${CERT_PATH}" -noout -subject 2>/dev/null | sed -n 's/.*CN[[:space:]]*=[[:space:]]*\([^,/]*\).*/\1/p' | tr -d '[:space:]' || true)"
            fi
            if [[ -n "${sni_val}" ]] && ! validate_domain "${sni_val}"; then
                sni_val=""
            fi
        fi
    fi
    if [[ "${ENABLE_FIREWALL}" == "0" ]] && printf '%s' "${bin_help}" | grep -q -- '-firewall'; then
        flag_args+=(-firewall=false)
    fi
    if [[ -n "${MESH_DIR}" ]]; then
        flag_args+=(-mesh "${MESH_DIR}")
        if [[ -n "${MESH_OUT}" ]]; then
            flag_args+=(-out "${MESH_OUT}")
        fi
    fi
    if printf '%s' "${bin_help}" | grep -q -- '-control'; then
        flag_args+=(-control "unix:${CONTROL_SOCK}")
    fi

    # 按主机内存自动配置 GOMEMLIMIT + GOGC + -conn-window
    # <=600 MiB: 140MiB + GOGC=50 + -conn-window 16M + zram/swap
    # 601..1200 MiB: 400MiB + GOGC=100
    # >1200 MiB: 省略 GOMEMLIMIT，由上游 heedMemory() 按 75% 物理内存或 cgroup 限额自动调节
    local ram_mb gomem="" gogc="100"
    ram_mb="$(get_ram_mb)"
    if (( ram_mb <= 600 )); then
        gomem="140MiB"
        gogc="50"
        if printf '%s' "${bin_help}" | grep -q -- '-conn-window'; then
            flag_args+=(-conn-window 16M)
            info "检测到小内存 VPS (${ram_mb} MiB RAM)，自动附加 -conn-window 16M（单客户端 recvCap 上限 68 MiB -> 36 MiB）"
        fi
        configure_low_ram_swap "${ram_mb}"
    elif (( ram_mb <= 1200 )); then
        gomem="400MiB"
    fi

    local hop_meta="off"
    if [[ "${ENABLE_HOP}" == "1" ]]; then
        hop_meta="${HOP_RANGE}"
    fi

    local flags_str="${flag_args[*]}"
    local gomem_line=""
    if [[ -n "${gomem}" ]]; then
        gomem_line=$'GOMEMLIMIT='"${gomem}"$'\n'
    fi
    write_env_file_atomic <<EOF
TSUBASA_PASSWORD=${psk}
${gomem_line}GOGC=${gogc}
TSUBASA_FLAGS=${flags_str}
YAMABIKO_PORT=${PORT}
YAMABIKO_TCP_PORT=${TCP_PORT}
YAMABIKO_FAKETCP_PORT=${FAKETCP_PORT}
YAMABIKO_HOP=${hop_meta}
YAMABIKO_LOOK=${LOOK}
YAMABIKO_LOOK_SITE=${LOOK_SITE}
YAMABIKO_TUN_ADDR=${TUN_ADDR}
YAMABIKO_SNI=${sni_val}
YAMABIKO_CERT_SNI=${CUSTOM_SNI:-${DEFAULT_SNI}}
YAMABIKO_HOST=${LINK_HOST}
YAMABIKO_DOMAIN=${DOMAIN}
YAMABIKO_NODE_NAME=${final_name}
YAMABIKO_WAN_IF=${WAN_IF}
YAMABIKO_FIREWALL=${ENABLE_FIREWALL}
YAMABIKO_MESH_DIR=${MESH_DIR}
YAMABIKO_OUT=${MESH_OUT}
EOF

    write_tun_service "${flag_args[@]}"

    systemctl daemon-reload
    systemctl enable tsubasa-tun.service >/dev/null
    systemctl restart tsubasa-tun.service

    configure_porthop_service
}

# 使用独立临时表名校验 nft 规则，避免旧表 tsubasa_hop (priority -100) 仍在内核中时
# `nft -c -f` 因 chain priority 变更 (-100 -> -92) 误判失败并静默回落到无 stranger 限速的简版
check_porthop_nft() {
    local nft_bin="$1"
    local nft_file="$2"
    local verbose="${3:-0}"
    local tmp_nft rc=0
    tmp_nft="$(mktemp /tmp/tsubasa-porthop-check.XXXXXX)" || return 1
    sed "s/ tsubasa_hop / tsubasa_hop_chk_$$ /g" "${nft_file}" > "${tmp_nft}"
    if [[ "${verbose}" == "1" ]]; then
        "${nft_bin}" -c -f "${tmp_nft}" || rc=$?
    else
        "${nft_bin}" -c -f "${tmp_nft}" >/dev/null 2>&1 || rc=$?
    fi
    rm -f "${tmp_nft}"
    return "${rc}"
}

# 端口跳跃服务 (v313.05: nat prerouting priority -92 位于 OpenNAT -95 与 nobodys -90 之间 + filter prerouting -150 陌生源限速；旧内核自动回落简版)
configure_porthop_service() {
    if [[ "${ENABLE_HOP}" == "1" ]]; then
        [[ -n "${WAN_IF}" ]] || die "启用端口跳跃时需要已知出口网卡名 (请通过 --wan-if 指定)"
        local nft_bin
        nft_bin="$(command -v nft)"
        validate_abs_path "${nft_bin}" || die "异常 nft 路径: ${nft_bin}"

        cat > "${HOP_NFT_FILE}" <<EOF
table inet tsubasa_hop {
    set seen4 { type ipv4_addr; size 16384; flags dynamic,timeout; timeout 10s; }
    set seen6 { type ipv6_addr; size 16384; flags dynamic,timeout; timeout 10s; }
    chain stranger {
        update @seen4 { ip saddr limit rate over 1000/second burst 2000 packets } drop
        update @seen6 { ip6 saddr and ffff:ffff:ffff:ffff:: limit rate over 1000/second burst 2000 packets } drop
        limit rate over 10000/second burst 10000 packets drop
    }
    chain comes {
        type filter hook prerouting priority -150; policy accept;
        ct state new iifname "${WAN_IF}" udp dport ${HOP_RANGE} udp dport != ${PORT} fib daddr type local jump stranger
    }
    chain prerouting {
        type nat hook prerouting priority -92; policy accept;
        iifname "${WAN_IF}" udp dport ${HOP_RANGE} counter redirect to :${PORT}
    }
}
EOF
        if ! check_porthop_nft "${nft_bin}" "${HOP_NFT_FILE}"; then
            cat > "${HOP_NFT_FILE}" <<EOF
table inet tsubasa_hop {
    chain prerouting {
        type nat hook prerouting priority -92; policy accept;
        iifname "${WAN_IF}" udp dport ${HOP_RANGE} counter redirect to :${PORT}
    }
}
EOF
            if ! check_porthop_nft "${nft_bin}" "${HOP_NFT_FILE}"; then
                cat > "${HOP_NFT_FILE}" <<EOF
table ip tsubasa_hop {
    chain prerouting {
        type nat hook prerouting priority -92; policy accept;
        iifname "${WAN_IF}" udp dport ${HOP_RANGE} counter redirect to :${PORT}
    }
}
table ip6 tsubasa_hop {
    chain prerouting {
        type nat hook prerouting priority -92; policy accept;
        iifname "${WAN_IF}" udp dport ${HOP_RANGE} counter redirect to :${PORT}
    }
}
EOF
                if ! check_porthop_nft "${nft_bin}" "${HOP_NFT_FILE}"; then
                    cat > "${HOP_NFT_FILE}" <<EOF
table ip tsubasa_hop {
    chain prerouting {
        type nat hook prerouting priority -92; policy accept;
        iifname "${WAN_IF}" udp dport ${HOP_RANGE} counter redirect to :${PORT}
    }
}
EOF
                    check_porthop_nft "${nft_bin}" "${HOP_NFT_FILE}" 1 || die "nft 端口跳跃规则校验失败，请检查 ${HOP_NFT_FILE}"
                fi
            fi
        fi
        chmod 0600 "${HOP_NFT_FILE}"

        cat > "${HOP_SERVICE}" <<EOF
[Unit]
Description=Tsubasa UDP Port Hopping (${HOP_RANGE} -> ${PORT})
After=network-online.target tsubasa-tun.service
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=-${nft_bin} delete table inet tsubasa_hop
ExecStart=-${nft_bin} delete table ip tsubasa_hop
ExecStart=-${nft_bin} delete table ip6 tsubasa_hop
ExecStart=${nft_bin} -f ${HOP_NFT_FILE}
ExecStop=-${nft_bin} delete table inet tsubasa_hop
ExecStop=-${nft_bin} delete table ip tsubasa_hop
ExecStop=-${nft_bin} delete table ip6 tsubasa_hop

[Install]
WantedBy=multi-user.target
EOF
        chmod 0644 "${HOP_SERVICE}"
        systemctl daemon-reload
        systemctl enable tsubasa-porthop.service >/dev/null
        systemctl restart tsubasa-porthop.service
    else
        if systemctl list-unit-files tsubasa-porthop.service >/dev/null 2>&1; then
            systemctl disable --now tsubasa-porthop.service 2>/dev/null || true
        fi
        rm -f "${HOP_SERVICE}" "${HOP_NFT_FILE}"
        nft delete table inet tsubasa_hop 2>/dev/null || true
        nft delete table ip tsubasa_hop 2>/dev/null || true
        nft delete table ip6 tsubasa_hop 2>/dev/null || true
        systemctl daemon-reload
    fi
}

# ---------- 8. 自动放行本机已启用的防火墙 (不主动开启未启用防火墙) ----------
iptables_allow_rule() {
    local bin="$1"
    shift
    if ! "${bin}" -C INPUT "$@" >/dev/null 2>&1; then
        "${bin}" -I INPUT 1 "$@" >/dev/null 2>&1 || true
    fi
}

configure_firewall() {
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        info "检测到 UFW 防火墙已启用，放行节点 UDP/TCP 端口及 TUN 转发..."
        if [[ "${ENABLE_HOP}" == "1" ]]; then
            ufw allow "${HOP_RANGE/-/:}/udp" comment "Yamabiko Tsubasa Hop" >/dev/null 2>&1 || true
        fi
        ufw allow "${PORT}/udp" comment "Yamabiko Tsubasa UDP" >/dev/null 2>&1 || true
        ufw allow "${TCP_PORT}/tcp" comment "Yamabiko Tsubasa TLS" >/dev/null 2>&1 || true
        if [[ -n "${FAKETCP_PORT}" ]]; then
            ufw allow "${FAKETCP_PORT/-/:}/tcp" comment "Yamabiko Tsubasa FakeTCP" >/dev/null 2>&1 || true
        fi
        if [[ -n "${WAN_IF}" ]]; then
            ufw route allow in on tsub0 out on "${WAN_IF}" comment "Yamabiko Tsubasa Forward" >/dev/null 2>&1 || true
        fi
        ok "UFW 规则已放行 (UDP ${PORT}, TCP ${TCP_PORT}${FAKETCP_PORT:+, Fake-TCP TCP ${FAKETCP_PORT}}, route tsub0 -> ${WAN_IF:-auto})"
    elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
        info "检测到 firewalld 已启用，放行节点 UDP/TCP 端口..."
        if [[ "${ENABLE_HOP}" == "1" ]]; then
            firewall-cmd --permanent --add-port="${HOP_RANGE}/udp" >/dev/null 2>&1 || true
        fi
        firewall-cmd --permanent --add-port="${PORT}/udp" >/dev/null 2>&1 || true
        firewall-cmd --permanent --add-port="${TCP_PORT}/tcp" >/dev/null 2>&1 || true
        if [[ -n "${FAKETCP_PORT}" ]]; then
            firewall-cmd --permanent --add-port="${FAKETCP_PORT}/tcp" >/dev/null 2>&1 || true
        fi
        firewall-cmd --reload >/dev/null 2>&1 || true
        ok "firewalld 规则已放行 (UDP ${PORT}, TCP ${TCP_PORT}${FAKETCP_PORT:+, Fake-TCP TCP ${FAKETCP_PORT}})"
    elif command -v iptables >/dev/null 2>&1; then
        local ipt_rules
        ipt_rules="$(iptables -S INPUT 2>/dev/null || true)"
        if printf '%s\n' "${ipt_rules}" | grep -qE '^(-P INPUT (DROP|REJECT)|.*-j (DROP|REJECT))'; then
            info "检测到 iptables INPUT 链存在拦截策略，放行节点 UDP/TCP 端口..."
            if [[ "${ENABLE_HOP}" == "1" ]]; then
                iptables_allow_rule iptables -p udp --dport "${HOP_RANGE/-/:}" -j ACCEPT
            fi
            iptables_allow_rule iptables -p udp --dport "${PORT}" -j ACCEPT
            iptables_allow_rule iptables -p tcp --dport "${TCP_PORT}" -j ACCEPT
            if [[ -n "${FAKETCP_PORT}" ]]; then
                iptables_allow_rule iptables -p tcp --dport "${FAKETCP_PORT/-/:}" -j ACCEPT
            fi
            if command -v ip6tables >/dev/null 2>&1 && ip6tables -S INPUT 2>/dev/null | grep -qE '^(-P INPUT (DROP|REJECT)|.*-j (DROP|REJECT))'; then
                if [[ "${ENABLE_HOP}" == "1" ]]; then
                    iptables_allow_rule ip6tables -p udp --dport "${HOP_RANGE/-/:}" -j ACCEPT
                fi
                iptables_allow_rule ip6tables -p udp --dport "${PORT}" -j ACCEPT
                iptables_allow_rule ip6tables -p tcp --dport "${TCP_PORT}" -j ACCEPT
                if [[ -n "${FAKETCP_PORT}" ]]; then
                    iptables_allow_rule ip6tables -p tcp --dport "${FAKETCP_PORT/-/:}" -j ACCEPT
                fi
            fi
            if command -v netfilter-persistent >/dev/null 2>&1; then
                netfilter-persistent save >/dev/null 2>&1 || true
            elif command -v service >/dev/null 2>&1 && [[ -x /etc/init.d/iptables ]]; then
                service iptables save >/dev/null 2>&1 || true
            fi
            ok "iptables 规则已放行 (UDP ${PORT}, TCP ${TCP_PORT}${FAKETCP_PORT:+, Fake-TCP TCP ${FAKETCP_PORT}})"
        fi
    fi
}

# ---------- 9. 验收检查 ----------
verify_deployment() {
    info "等待 tsubasa-tun 启动并验证虚拟网卡与双栈监听..."
    local i
    for i in $(seq 1 15); do
        if systemctl is-active --quiet tsubasa-tun.service && ip link show dev tsub0 >/dev/null 2>&1; then
            break
        fi
        sleep 0.5
    done

    if ! systemctl is-active --quiet tsubasa-tun.service; then
        err "tsubasa-tun 启动失败，最近日志如下:"
        journalctl -u tsubasa-tun.service -n 30 --no-pager >&2 || true
        exit 1
    fi
    if ! ip link show dev tsub0 >/dev/null 2>&1; then
        err "未检测到 tsub0 虚拟网卡，最近日志如下:"
        journalctl -u tsubasa-tun.service -n 30 --no-pager >&2 || true
        exit 1
    fi
    if [[ "${ENABLE_HOP}" == "1" ]] && ! systemctl is-active --quiet tsubasa-porthop.service; then
        err "tsubasa-porthop 服务未正常运行:"
        journalctl -u tsubasa-porthop.service -n 20 --no-pager >&2 || true
        exit 1
    fi
    local udp_ok="no" tcp_ok="no" ft_ok="no" ft_info="" ctl_info="" ctl_sock
    if ss -H -ulnp 2>/dev/null | grep -qE "(:|\])${PORT}[[:space:]]"; then udp_ok="yes"; fi
    if ss -H -tlnp 2>/dev/null | grep -qE "(:|\])${TCP_PORT}[[:space:]]"; then tcp_ok="yes"; fi
    if [[ -n "${FAKETCP_PORT}" ]]; then
        local ft_first="${FAKETCP_PORT%-*}"
        if ss -H -tlnp 2>/dev/null | grep -E "(:|\])${ft_first}[[:space:]]" | grep -q "tsubasa-tun"; then
            ft_ok="yes"
        fi
        ft_info=", FakeTCP:${FAKETCP_PORT}=${ft_ok}"
    fi
    ctl_sock="$(extract_control_sock "$(read_env_var TSUBASA_FLAGS)")"
    if [[ -S "${ctl_sock}" ]]; then ctl_info=", control=${ctl_sock}"; fi
    ok "服务验收通过: tsubasa-tun=active, tsub0=$(ip -4 -o addr show dev tsub0 | awk '{print $4; exit}'), UDP:${PORT}=${udp_ok}, TCP:${TCP_PORT}=${tcp_ok}${ft_info}${ctl_info}"
}

# ---------- 10. 输出 tsubasa:// 分享链接 ----------
print_share_link() {
    [[ -f "${ENV_FILE}" ]] || die "未找到配置文件 ${ENV_FILE}，请先执行安装"

    local psk port tcp_port faketcp_port hop sni cert_sni saved_host saved_domain name pub_ip query link flags="" has_tcp="0" masq="" look="" look_site="" look_host="" faketcp_link="" mesh_dir="" mesh_out="" fw_cfg=""
    psk="$(read_env_var TSUBASA_PASSWORD)"
    port="$(read_env_var YAMABIKO_PORT)"
    tcp_port="$(read_env_var YAMABIKO_TCP_PORT)"
    faketcp_port="$(read_env_var YAMABIKO_FAKETCP_PORT)"
    hop="$(read_env_var YAMABIKO_HOP)"
    look="$(read_env_var YAMABIKO_LOOK)"
    look_site="$(read_env_var YAMABIKO_LOOK_SITE)"
    sni="$(read_env_var YAMABIKO_SNI)"
    cert_sni="$(read_env_var YAMABIKO_CERT_SNI)"
    saved_host="$(read_env_var YAMABIKO_HOST)"
    saved_domain="$(read_env_var YAMABIKO_DOMAIN)"
    name="${NODE_NAME:-$(read_env_var YAMABIKO_NODE_NAME)}"
    mesh_dir="$(read_env_var YAMABIKO_MESH_DIR)"
    mesh_out="$(read_env_var YAMABIKO_OUT)"
    fw_cfg="$(read_env_var YAMABIKO_FIREWALL)"
    flags="$(read_env_var TSUBASA_FLAGS)"

    if [[ -z "${port}" ]]; then
        port="$(printf '%s' "${flags}" | sed -nE 's/.*-listen[[:space:]]+[^[:space:]]*:([0-9]+).*/\1/p')"
        port="${port:-15300}"
    fi
    if printf '%s' "${flags}" | grep -qE '(^|[[:space:]])-tcp-listen([[:space:]]|$)'; then
        has_tcp="1"
    fi
    if [[ -z "${tcp_port}" ]]; then
        tcp_port="$(printf '%s' "${flags}" | sed -nE 's/.*-tcp-listen[[:space:]]+[^[:space:]]*:([0-9]+).*/\1/p')"
        tcp_port="${tcp_port:-${port}}"
    fi
    if [[ -z "${faketcp_port}" ]]; then
        faketcp_port="$(printf '%s' "${flags}" | sed -nE 's/.*-faketcp-listen[[:space:]]+[^[:space:]]*:([0-9]+(-[0-9]+)?).*/\1/p')"
    fi
    if [[ -z "${look}" ]]; then
        look="$(printf '%s' "${flags}" | sed -nE 's/.*-look[[:space:]]+([^[:space:]]+).*/\1/p')"
        look="${look:-auto}"
    fi
    if [[ -z "${look_site}" ]]; then
        look_site="$(printf '%s' "${flags}" | sed -nE 's/.*-look-site[[:space:]]+([^[:space:]]+).*/\1/p')"
    fi
    if [[ -z "${mesh_dir}" ]]; then
        mesh_dir="$(printf '%s' "${flags}" | sed -nE 's/.*-mesh[[:space:]]+([^[:space:]]+).*/\1/p')"
    fi
    if [[ -z "${mesh_out}" ]]; then
        mesh_out="$(printf '%s' "${flags}" | sed -nE 's/.*-out[[:space:]]+([^[:space:]]+).*/\1/p')"
    fi
    masq="$(printf '%s' "${flags}" | sed -nE 's/.*-tcp-masquerade[[:space:]]+([^[:space:]]+).*/\1/p')"
    if [[ -z "${sni}" ]]; then
        sni="$(printf '%s' "${flags}" | sed -nE 's#.*/etc/letsencrypt/live/([^/[:space:]]+)/fullchain\.pem.*#\1#p')"
    fi
    if [[ -z "${hop}" ]]; then
        if [[ -f "${HOP_NFT_FILE}" ]]; then
            hop="$(awk '/udp dport/ {for(i=1;i<=NF;i++) if($i=="dport"){print $(i+1); exit}}' "${HOP_NFT_FILE}" || true)"
        fi
        hop="${hop:-off}"
    fi
    if [[ -z "${name}" ]]; then
        name="$(detect_default_node_name)"
    fi
    name="$(sanitize_name "${name}")"

    detect_wan_if 2>/dev/null || true
    pub_ip="$(detect_public_ip)"
    local link_host="${saved_host:-${saved_domain:-${pub_ip}}}"
    if [[ "${link_host}" == *:* && "${link_host}" != \[*\] ]]; then
        link_host="[${link_host}]"
    fi

    local hint_sni="${look_site%:*}"
    hint_sni="${hint_sni:-${sni:-${cert_sni:-${DEFAULT_SNI}}}}"
    local tun_addr_env masked_net="10.9.0.0/24"
    tun_addr_env="$(read_env_var YAMABIKO_TUN_ADDR)"
    if [[ -n "${tun_addr_env}" ]] && command -v python3 >/dev/null 2>&1; then
        masked_net="$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_interface(sys.argv[1].split(",")[0]).network)' "${tun_addr_env}" 2>/dev/null || echo "10.9.0.0/24")"
    fi

    local hop_q=""
    if [[ -n "${hop}" && "${hop}" != "off" ]]; then
        hop_q="&hop=${hop}"
    fi
    if [[ "${look}" == "none" ]]; then
        # 显式关闭拟态 (--look none)：回落使用传统 obfs=tls 混淆
        query="obfs=tls${hop_q}"
        if [[ -n "${sni}" ]]; then
            query="${query}&sni=${sni}"
        fi
    else
        # 默认 (--look auto / --look quic) 导出 QUIC 拟态链接 (look=quic&hello=browser)：
        # 服务端全栈自动兼容 look=quic / look=tls / obfs / TCP-TLS / Fake-TCP；
        # 未自定义伪装站时省略 sni=，让客户端自动启用 29 站点 Akamai HTTP/3 轮换（四端与原版双向兼容）。
        query="look=quic&hello=browser${hop_q}"
        if [[ -n "${look_site}" && "${look_site}" != "${DEFAULT_LOOK_SITE}" ]]; then
            look_host="${look_site%:*}"
            query="look=quic&sni=${look_host}&hello=browser${hop_q}"
        elif [[ "${look}" == "quic" && -n "${hint_sni}" && "${hint_sni}" != "${DEFAULT_SNI}" ]]; then
            query="look=quic&sni=${hint_sni}&hello=browser${hop_q}"
        fi
    fi
    if [[ -n "${faketcp_port}" ]]; then
        query="${query}&faketcp=${faketcp_port}"
        local ft_first="${faketcp_port%-*}"
        # 官方 v314.03 与 Yamabiko 双向兼容：transport=faketcp 下使用 look=tls（默认省略 sni 自动 29 站轮换）
        if [[ -n "${look_site}" && "${look_site}" != "${DEFAULT_LOOK_SITE}" ]]; then
            faketcp_link="tsubasa://${psk}@${link_host}:${ft_first}?transport=faketcp&look=tls&sni=${hint_sni}&hello=browser#${name}-FakeTCP"
        else
            faketcp_link="tsubasa://${psk}@${link_host}:${ft_first}?transport=faketcp&look=tls&hello=browser#${name}-FakeTCP"
        fi
    fi
    link="tsubasa://${psk}@${link_host}:${port}?${query}#${name}"
    local upstream_link="tsubasa://${psk}@${link_host}:${port}?look=quic&hello=browser&ip=${masked_net}#${name}"

    if [[ "${JSON_OUTPUT}" == "1" ]]; then
        local ver_str active_str json_payload
        ver_str="$("${BIN_PATH}" -version 2>&1 || echo "unknown")"
        active_str="$(systemctl is-active tsubasa-tun.service 2>/dev/null || echo "unknown")"
        json_payload="$(python3 - "${ver_str}" "${active_str}" "${pub_ip}" "${port}" "${tcp_port}" "${faketcp_port}" "${hop}" "${look}" "${hint_sni}" "${look_site}" "${mesh_dir}" "${psk}" "${link}" "${faketcp_link}" "${upstream_link}" "${name}" "${link_host}" <<'PY'
import json, sys
print(json.dumps({
    "version": sys.argv[1],
    "active": sys.argv[2],
    "ip": sys.argv[3],
    "host": sys.argv[17],
    "port": int(sys.argv[4]) if sys.argv[4].isdigit() else sys.argv[4],
    "tcp_port": int(sys.argv[5]) if sys.argv[5].isdigit() else sys.argv[5],
    "faketcp_port": sys.argv[6],
    "hop": sys.argv[7],
    "look": sys.argv[8],
    "sni": sys.argv[9],
    "look_site": sys.argv[10],
    "mesh_dir": sys.argv[11],
    "psk": sys.argv[12],
    "link": sys.argv[13],
    "faketcp_link": sys.argv[14],
    "upstream_link": sys.argv[15],
    "name": sys.argv[16],
}, ensure_ascii=False, indent=2))
PY
)"
        if [[ "${JSON_OUT_FD:-1}" == "3" ]]; then
            printf '%s\n' "${json_payload}" >&3
        else
            printf '%s\n' "${json_payload}"
        fi
        return 0
    fi

    printf '\n'
    printf "${C_GREEN}======================================================================${C_RESET}\n"
    printf "${C_BOLD}  Yamabiko / Tsubasa 节点部署完成！${C_RESET}\n"
    printf "${C_GREEN}======================================================================${C_RESET}\n"
    printf "  服务端版本 : %s\n" "$("${BIN_PATH}" -version 2>&1 || echo "unknown")"
    printf "  公网地址   : %s:%s (网卡: %s)\n" "${pub_ip}" "${port}" "${WAN_IF:-auto}"
    if [[ "${link_host}" != "${pub_ip}" && "${link_host}" != "[${pub_ip}]" ]]; then
        printf "  连接域名   : %s:%s\n" "${link_host}" "${port}"
    fi
    printf "  端口跳跃   : %s\n" "${hop}"
    if [[ "${look}" == "quic" ]]; then
        printf "  拟态模式   : v314.03 全栈自动拟态 + Chrome 159 TLS 1.3 TCP 透传 (-look quic, 目标: %s)\n" "${look_site:-${hint_sni}:443}"
    else
        printf "  拟态模式   : v314.03 全栈自动拟态 (默认导出 QUIC 拟态链接，同端口兼容 look=quic / look=tls / obfs / TCP-TLS%s)\n" "${look_site:+, 目标: ${look_site}}"
    fi
    if [[ "${has_tcp}" == "1" ]]; then
        if [[ "${look}" == "quic" ]]; then
            printf "  TCP 回落   : 已开启 (TCP :%s, Chrome 159 TLS 1.3 拟态透传 -> %s，免本地证书)\n" "${tcp_port}" "${look_site:-${hint_sni}:443}"
        elif [[ -n "${sni}" ]]; then
            printf "  TCP 回落   : 已开启 (TCP :%s, 开箱自动识别 Chrome 159 look=tls + 标准 TCP/TLS [SNI: %s] + HTTPS 伪装%s)\n" "${tcp_port}" "${sni}" "${masq:+: ${masq}}"
        else
            printf "  TCP 回落   : 已开启 (TCP :%s, 开箱自动识别 Chrome 159 look=tls + 标准 TCP/TLS [自签 CN=%s] + HTTPS 伪装%s)\n" "${tcp_port}" "${cert_sni:-${DEFAULT_SNI}}" "${masq:+: ${masq}}"
        fi
    else
        printf "  TCP 回落   : 未开启 (纯 UDP 模式)\n"
    fi
    if [[ -n "${faketcp_port}" ]]; then
        if [[ "${look}" == "quic" || -n "${look_site}" ]]; then
            printf "  Fake-TCP   : 已开启 (TCP :%s, 内核原生 TCP 监听 + TCP_REPAIR 接管 + 原生站点透传，与 UDP/TLS 三栈共享 TUN)\n" "${faketcp_port}"
        else
            printf "  Fake-TCP   : 已开启 (TCP :%s, 内核原生 TCP 监听 + TCP_REPAIR 接管 + 自动拟态，与 UDP/TLS 三栈共享 TUN)\n" "${faketcp_port}"
        fi
    fi
    if [[ "${fw_cfg}" == "0" ]] || printf '%s' "${flags}" | grep -qE '(^|[[:space:]])-firewall=false([[:space:]]|$)'; then
        printf "  内置防火墙 : 已关闭 (-firewall=false)\n"
    else
        printf "  内置防火墙 : 已开启 (nftables 泛洪防护 + OpenNAT + Flowtable + CVE-2021-3773 隔离)\n"
    fi
    if [[ -n "${mesh_dir}" ]]; then
        printf "  Mesh 组网  : 已开启 (%s%s)\n" "${mesh_dir}" "${mesh_out:+, 出口 -out=${mesh_out}}"
    fi
    if printf '%s' "${flags}" | grep -qE '(^|[[:space:]])-control([[:space:]]|$)'; then
        printf "  控制接口   : unix:%s (--status 可查 /v1/users 与 /v1/flows)\n" "$(extract_control_sock "${flags}")"
    fi
    printf "  连接密钥   : %s\n" "${psk}"
    printf '\n'
    printf "${C_CYAN}  1. 全平台通用三栈链接 (默认 QUIC 拟态 · Yamabiko iOS / macOS / Android / Windows):${C_RESET}\n"
    printf "  %s\n" "${link}"
    if [[ -n "${faketcp_link}" ]]; then
        printf '\n'
        printf "${C_CYAN}  2. Fake-TCP 专用直连链接 (Yamabiko 桌面端 & 原版 AFK-in-RL/yamabiko 双向兼容):${C_RESET}\n"
        printf "  %s\n" "${faketcp_link}"
    fi
    printf '\n'
    printf "${C_CYAN}  3. 官方原版 AFK-in-RL/yamabiko v314.03 兼容链接 (自动 29 Akamai 站点轮换):${C_RESET}\n"
    printf "  %s\n" "${upstream_link}"
    printf '\n'
    printf "${C_YELLOW}  提示:${C_RESET} 请确认云厂商安全组已放行 UDP %s" "$([[ "${hop}" != "off" ]] && echo "${hop}" || echo "${port}")"
    if [[ "${has_tcp}" == "1" ]]; then
        printf "、TCP %s" "${tcp_port}"
    fi
    if [[ -n "${faketcp_port}" ]]; then
        printf " 与 TCP %s (Fake-TCP)" "${faketcp_port}"
    fi
    printf "。\n"
    printf "  快捷管理: sudo yamabiko-node (交互菜单) | --status | --show-link [--json] | --apply | --upgrade | --uninstall\n"
    printf "${C_GREEN}======================================================================${C_RESET}\n\n"
}

# ---------- 11. 运维动作: upgrade / status / uninstall ----------
do_upgrade() {
    require_root
    require_linux_systemd
    validate_upgrade_inputs
    [[ -f "${ENV_FILE}" ]] || die "未检测到已安装的配置 ${ENV_FILE}，请直接执行安装命令"

    # 跨代 Wire Protocol 升级门禁 (v1 -> v2 必须显式传入 --allow-protocol-upgrade)
    check_protocol_upgrade_guardrail "pre"

    # 在替换二进制与配置前记录版本与文件摘要，用于判断升级后能否走 systemctl reload 0.2s 热升级
    local old_ver="" old_num="" old_env_sha="" old_unit_sha=""
    if [[ -x "${BIN_PATH}" ]]; then
        old_ver="$("${BIN_PATH}" -version 2>&1 || true)"
        if [[ "${old_ver}" =~ ([0-9]+\.[0-9]+) ]]; then
            old_num="${BASH_REMATCH[1]}"
        fi
    fi
    if [[ -f "${ENV_FILE}" ]]; then
        old_env_sha="$(sha256sum "${ENV_FILE}" 2>/dev/null | awk '{print $1}' || true)"
    fi
    if [[ -f "${TUN_SERVICE}" ]]; then
        old_unit_sha="$(sha256sum "${TUN_SERVICE}" 2>/dev/null | awk '{print $1}' || true)"
    fi

    install_deps 0
    detect_wan_if 2>/dev/null || true
    build_or_install_binary
    configure_sysctl

    # 收紧历史安装目录权限，防止后续秘钥/配置暴露
    install -d -m 0700 "${CONF_DIR}"
    [[ -d "${TLS_DIR}" ]] && chmod 0700 "${TLS_DIR}" 2>/dev/null || true

    local cur_flags existing_port existing_tcp_port existing_faketcp_port existing_hop existing_tun_addr existing_look existing_look_site existing_masq existing_sni existing_mesh_dir existing_mesh_out existing_fw need_fw="0" bin_help="" ram_mb
    cur_flags="$(read_env_var TSUBASA_FLAGS)"
    bin_help="$("${BIN_PATH}" -h 2>&1 || true)"

    existing_port="$(read_env_var YAMABIKO_PORT)"
    if [[ -z "${existing_port}" ]]; then
        existing_port="$(printf '%s' "${cur_flags}" | sed -nE 's/.*-listen[[:space:]]+[^[:space:]]*:([0-9]+).*/\1/p')"
    fi
    if [[ "${PORT_EXPLICIT}" != "1" ]]; then
        PORT="${existing_port:-${PORT}}"
    else
        need_fw="1"
    fi

    existing_tcp_port="$(read_env_var YAMABIKO_TCP_PORT)"
    if [[ -z "${existing_tcp_port}" ]]; then
        existing_tcp_port="$(printf '%s' "${cur_flags}" | sed -nE 's/.*-tcp-listen[[:space:]]+[^[:space:]]*:([0-9]+).*/\1/p')"
    fi
    if [[ "${TCP_PORT_EXPLICIT}" != "1" ]]; then
        TCP_PORT="${existing_tcp_port:-${PORT}}"
    else
        need_fw="1"
    fi

    existing_faketcp_port="$(read_env_var YAMABIKO_FAKETCP_PORT)"
    if [[ -z "${existing_faketcp_port}" ]]; then
        existing_faketcp_port="$(printf '%s' "${cur_flags}" | sed -nE 's/.*-faketcp-listen[[:space:]]+[^[:space:]]*:([0-9]+(-[0-9]+)?).*/\1/p')"
    fi
    if [[ "${FAKETCP_PORT_EXPLICIT}" != "1" ]]; then
        FAKETCP_PORT="${existing_faketcp_port}"
    else
        resolve_default_faketcp_port
        need_fw="1"
    fi
    if [[ -n "${FAKETCP_PORT}" ]]; then
        if port_overlaps_spec "${PORT}" "${FAKETCP_PORT}" || port_overlaps_spec "${TCP_PORT}" "${FAKETCP_PORT}"; then
            die "--faketcp-port (${FAKETCP_PORT}) 不能与 --port (${PORT}) 或 --tcp-port (${TCP_PORT}) 重叠"
        fi
        if ! printf '%s' "${bin_help}" | grep -q -- '-faketcp-listen'; then
            die "当前 tsubasa-tun 二进制不支持 -faketcp-listen"
        fi
    fi

    existing_look="$(read_env_var YAMABIKO_LOOK)"
    existing_look_site="$(read_env_var YAMABIKO_LOOK_SITE)"
    if [[ -z "${existing_look}" ]]; then
        existing_look="$(printf '%s' "${cur_flags}" | sed -nE 's/.*-look[[:space:]]+([^[:space:]]+).*/\1/p')"
        existing_look="${existing_look:-auto}"
    fi
    if [[ -z "${existing_look_site}" ]]; then
        existing_look_site="$(printf '%s' "${cur_flags}" | sed -nE 's/.*-look-site[[:space:]]+([^[:space:]]+).*/\1/p')"
    fi
    if [[ "${LOOK_EXPLICIT}" != "1" ]]; then
        LOOK="${existing_look}"
    fi
    if [[ "${LOOK_SITE_EXPLICIT}" != "1" ]]; then
        LOOK_SITE="${existing_look_site}"
    fi
    if [[ "${LOOK}" == "quic" ]]; then
        if [[ -z "${LOOK_SITE}" ]]; then
            LOOK_SITE="${CUSTOM_SNI:+${CUSTOM_SNI}:443}"
            LOOK_SITE="${LOOK_SITE:-${DEFAULT_LOOK_SITE}}"
        fi
        validate_look_site "${LOOK_SITE}" || die "无效伪装站点 (--look-site): ${LOOK_SITE}"
        if [[ -n "${DOMAIN}" || -n "${CERT_PATH}" || -n "${KEY_PATH}" ]]; then
            die "--look quic 模式下不可同时指定 --domain/--cert/--key（TCP 回落直接模拟 --look-site 的 TLS 1.3 证书与握手）"
        fi
        if ! printf '%s' "${bin_help}" | grep -q -- '-look-site'; then
            die "当前 tsubasa-tun 二进制不支持 -look / -look-site"
        fi
    elif [[ -n "${FAKETCP_PORT}" && -z "${LOOK_SITE}" ]]; then
        LOOK_SITE="${CUSTOM_SNI:+${CUSTOM_SNI}:443}"
        LOOK_SITE="${LOOK_SITE:-${DEFAULT_LOOK_SITE}}"
        validate_look_site "${LOOK_SITE}" || die "无效伪装站点 (--look-site): ${LOOK_SITE}"
    elif [[ -n "${LOOK_SITE}" ]]; then
        validate_look_site "${LOOK_SITE}" || die "无效伪装站点 (--look-site): ${LOOK_SITE}"
    fi

    existing_masq="$(printf '%s' "${cur_flags}" | sed -nE 's/.*-tcp-masquerade[[:space:]]+([^[:space:]]+).*/\1/p')"
    if [[ "${MASQUERADE_EXPLICIT}" != "1" ]]; then
        if [[ -n "${existing_masq}" ]]; then
            TCP_MASQUERADE="${existing_masq}"
        fi
    fi

    existing_tun_addr="$(read_env_var YAMABIKO_TUN_ADDR)"
    if [[ -z "${existing_tun_addr}" ]]; then
        existing_tun_addr="$(printf '%s' "${cur_flags}" | sed -nE 's/.*-tun-addr[[:space:]]+([^[:space:]]+).*/\1/p')"
    fi
    if [[ "${TUN_ADDR_EXPLICIT}" != "1" ]]; then
        TUN_ADDR="${existing_tun_addr:-${TUN_ADDR}}"
    fi

    existing_mesh_dir="$(read_env_var YAMABIKO_MESH_DIR)"
    if [[ -z "${existing_mesh_dir}" ]]; then
        existing_mesh_dir="$(printf '%s' "${cur_flags}" | sed -nE 's/.*-mesh[[:space:]]+([^[:space:]]+).*/\1/p')"
    fi
    if [[ "${MESH_DIR_EXPLICIT}" != "1" ]]; then
        MESH_DIR="${existing_mesh_dir}"
    fi
    if [[ ( "${MESH_NEW}" == "1" || -n "${MESH_JOIN}" ) && -z "${MESH_DIR}" ]]; then
        die "--mesh-new / --mesh-join 必须同时指定 --mesh <目录>"
    fi

    existing_mesh_out="$(read_env_var YAMABIKO_OUT)"
    if [[ -z "${existing_mesh_out}" ]]; then
        existing_mesh_out="$(printf '%s' "${cur_flags}" | sed -nE 's/.*-out[[:space:]]+([^[:space:]]+).*/\1/p')"
    fi
    if [[ "${MESH_OUT_EXPLICIT}" != "1" ]]; then
        MESH_OUT="${existing_mesh_out}"
    fi
    if [[ -z "${MESH_DIR}" ]]; then
        if [[ "${MESH_OUT_EXPLICIT}" == "1" && -n "${MESH_OUT}" ]]; then
            die "--out 必须配合 --mesh <目录> 使用"
        fi
        MESH_OUT=""
    fi

    existing_fw="$(read_env_var YAMABIKO_FIREWALL)"
    if [[ -z "${existing_fw}" ]]; then
        if printf '%s' "${cur_flags}" | grep -qE '(^|[[:space:]])-firewall=false([[:space:]]|$)'; then
            existing_fw="0"
        else
            existing_fw="1"
        fi
    fi
    if [[ "${FIREWALL_EXPLICIT}" != "1" ]]; then
        ENABLE_FIREWALL="${existing_fw}"
    fi

    if [[ -n "${MESH_DIR}" ]]; then
        local up_display_name="${NODE_NAME:-$(read_env_var YAMABIKO_NODE_NAME)}"
        up_display_name="${up_display_name:-$(hostname -s 2>/dev/null || echo yamabiko-node)}"
        setup_mesh_dir "${up_display_name}"
    fi

    existing_hop="$(read_env_var YAMABIKO_HOP)"
    if [[ "${HOP_EXPLICIT}" != "1" ]]; then
        if [[ -n "${existing_hop}" && "${existing_hop}" != "off" ]]; then
            HOP_RANGE="${existing_hop}"
            ENABLE_HOP="1"
        elif [[ -f "${HOP_SERVICE}" ]]; then
            if [[ -f "${HOP_NFT_FILE}" ]]; then
                local parsed_hop
                parsed_hop="$(sed -nE 's/.*udp dport ([0-9]+-[0-9]+).*/\1/p' "${HOP_NFT_FILE}" | head -n 1)"
                if [[ -n "${parsed_hop}" ]]; then
                    HOP_RANGE="${parsed_hop}"
                fi
            fi
            ENABLE_HOP="1"
        else
            ENABLE_HOP="0"
        fi
    else
        need_fw="1"
    fi
    if [[ -z "${WAN_IF}" ]]; then
        WAN_IF="$(read_env_var YAMABIKO_WAN_IF)"
    fi
    if [[ -z "${WAN_IF}" && -f "${HOP_NFT_FILE}" ]]; then
        local parsed_wan
        parsed_wan="$(sed -nE 's/.*iifname "([^"]+)".*/\1/p' "${HOP_NFT_FILE}" | head -n 1)"
        if [[ -n "${parsed_wan}" ]] && validate_wan_if "${parsed_wan}"; then
            WAN_IF="${parsed_wan}"
        fi
    fi
    if [[ "${ENABLE_HOP}" == "1" ]] && [[ "${PORT_EXPLICIT}" == "1" || "${HOP_EXPLICIT}" == "1" || ! -f "${HOP_NFT_FILE}" ]]; then
        [[ -n "${WAN_IF}" ]] || die "启用端口跳跃时需要已知出口网卡名 (请通过 --wan-if 指定)"
    fi

    # 若当前处于非 --look quic 模式且需要 TLS 证书（首次开启 TCP/TLS、从 --look quic 切回 auto，或显式传入 --domain/--cert/--sni）
    local need_tls_cert="0"
    if [[ "${LOOK}" != "quic" ]]; then
        if [[ -n "${DOMAIN}" || -n "${CERT_PATH}" || "${CUSTOM_SNI_EXPLICIT}" == "1" ]] \
           || ! printf '%s' "${cur_flags}" | grep -qE '(^|[[:space:]])-tcp-cert([[:space:]]|$)'; then
            need_tls_cert="1"
        fi
    fi
    if [[ "${need_tls_cert}" == "1" ]]; then
        setup_tls_cert
    fi

    local existing_cert_sni final_cert_sni
    existing_cert_sni="$(read_env_var YAMABIKO_CERT_SNI)"
    if [[ "${CUSTOM_SNI_EXPLICIT}" == "1" ]]; then
        final_cert_sni="${CUSTOM_SNI}"
    else
        final_cert_sni="${existing_cert_sni:-${DEFAULT_SNI}}"
    fi

    existing_sni="$(read_env_var YAMABIKO_SNI)"
    local final_sni="${existing_sni}"
    if [[ "${LOOK}" == "quic" ]]; then
        final_sni="${LOOK_SITE%:*}"
    elif [[ "${need_tls_cert}" == "1" ]]; then
        final_sni=""
        if [[ "${SELF_SIGNED_CERT}" != "1" ]]; then
            final_sni="${DOMAIN}"
            if [[ -z "${final_sni}" && -n "${CERT_PATH}" ]]; then
                final_sni="$(openssl x509 -in "${CERT_PATH}" -noout -subject 2>/dev/null | sed -n 's/.*CN[[:space:]]*=[[:space:]]*\([^,/]*\).*/\1/p' | tr -d '[:space:]' || true)"
            fi
            if [[ -n "${final_sni}" ]] && ! validate_domain "${final_sni}"; then
                final_sni=""
            fi
        fi
    fi

    ram_mb="$(get_ram_mb)"
    local low_ram_flag="0" mid_ram_flag="0" has_control="0" has_conn_window="0" has_masq_flag="0" has_firewall_flag="0"
    if printf '%s' "${bin_help}" | grep -q -- '-control'; then has_control="1"; fi
    if printf '%s' "${bin_help}" | grep -q -- '-conn-window'; then has_conn_window="1"; fi
    if printf '%s' "${bin_help}" | grep -q -- '-tcp-masquerade'; then has_masq_flag="1"; fi
    if printf '%s' "${bin_help}" | grep -q -- '-firewall'; then has_firewall_flag="1"; fi
    if (( ram_mb <= 600 )); then
        low_ram_flag="1"
        configure_low_ram_swap "${ram_mb}"
        if [[ -f /etc/systemd/system/tsubasa-tun.service.d/mem.conf ]]; then
            cat > /etc/systemd/system/tsubasa-tun.service.d/mem.conf <<'MEOF'
[Service]
Environment=GOMEMLIMIT=140MiB
Environment=GOGC=50
MEOF
            systemctl daemon-reload 2>/dev/null || true
        fi
    elif (( ram_mb <= 1200 )); then
        mid_ram_flag="1"
    fi

    if [[ -n "${cur_flags}" ]]; then
        ensure_work_tmp_dir
        local flags_out_file="${WORK_TMP_DIR}/upgrade-flags.txt"
        python3 - "${cur_flags}" "${flags_out_file}" \
            "${PORT}" "${TCP_PORT}" "${FAKETCP_PORT}" "${LOOK}" "${LOOK_SITE}" \
            "${TUN_ADDR}" "${CERT_PATH}" "${KEY_PATH}" "${TCP_MASQUERADE}" \
            "${MASQUERADE_EXPLICIT}" "${CONTROL_SOCK}" \
            "${has_control}" "${has_conn_window}" "${has_masq_flag}" "${low_ram_flag}" \
            "${MESH_DIR}" "${MESH_OUT}" "${ENABLE_FIREWALL}" "${has_firewall_flag}" <<'PY'
import sys
from pathlib import Path

tokens = sys.argv[1].split()
out_file = Path(sys.argv[2])
port = sys.argv[3]
tcp_port = sys.argv[4]
faketcp_port = sys.argv[5]
look = sys.argv[6]
look_site = sys.argv[7]
tun_addr = sys.argv[8]
cert_path = sys.argv[9]
key_path = sys.argv[10]
tcp_masq = sys.argv[11]
masq_explicit = sys.argv[12] == "1"
control_sock = sys.argv[13]
has_control = sys.argv[14] == "1"
has_conn_window = sys.argv[15] == "1"
has_masq_flag = sys.argv[16] == "1"
low_ram = sys.argv[17] == "1"
mesh_dir = sys.argv[18]
mesh_out = sys.argv[19]
enable_fw = sys.argv[20] == "1"
has_fw_flag = sys.argv[21] == "1"

# Parse existing tokens preserving order and any custom operator flags (-peers, -max-rate, etc.)
val_flags = {
    "-mode", "-listen", "-tcp-listen", "-tcp-cert", "-tcp-key", "-tcp-masquerade",
    "-faketcp-listen", "-tun-addr", "-tun", "-tun-mtu", "-look", "-look-site",
    "-obfs-prefix", "-control", "-conn-window", "-max-rate", "-peers",
    "-carry-listen", "-carry-password", "-idle", "-transport", "-mtu",
    "-policy", "-window", "-fec-gen", "-fec-min", "-fec-target",
    "-reorder-hold", "-reorder-depth", "-config", "-password",
    "-mesh", "-out",
}
bool_flags = {
    "-gateway", "-multi", "-streams", "-fec", "-harq", "-cc", "-obfs",
    "-reorder", "-tail-repair", "-client-to-client", "-firewall", "-v",
}

pairs = []
i = 0
while i < len(tokens):
    t = tokens[i]
    if t in val_flags and i + 1 < len(tokens):
        pairs.append([t, tokens[i + 1]])
        i += 2
    else:
        pairs.append([t, None])
        i += 1

def remove_flag(name):
    pairs[:] = [p for p in pairs if p[0] != name and not p[0].startswith(name + "=")]

def has_flag(name):
    return any(p[0] == name or p[0].startswith(name + "=") for p in pairs)

def set_val_flag(name, val):
    for p in pairs:
        if p[0] == name:
            p[1] = val
            return
    pairs.append([name, val])

def ensure_bool_flag(name):
    if not has_flag(name):
        pairs.append([name, None])

set_val_flag("-listen", f":{port}")
set_val_flag("-tcp-listen", f":{tcp_port}")
set_val_flag("-tun-addr", tun_addr)

if faketcp_port:
    set_val_flag("-faketcp-listen", f":{faketcp_port}")
else:
    remove_flag("-faketcp-listen")

ensure_bool_flag("-streams")

if look == "quic":
    remove_flag("-obfs")
    remove_flag("-obfs-prefix")
    remove_flag("-tcp-cert")
    remove_flag("-tcp-key")
    remove_flag("-tcp-masquerade")
    set_val_flag("-look", "quic")
    set_val_flag("-look-site", look_site)
else:
    remove_flag("-look")
    remove_flag("-obfs")
    remove_flag("-obfs-prefix")
    if look_site:
        set_val_flag("-look-site", look_site)
    else:
        remove_flag("-look-site")
    if cert_path and key_path:
        set_val_flag("-tcp-cert", cert_path)
        set_val_flag("-tcp-key", key_path)
    if has_masq_flag:
        if masq_explicit:
            if tcp_masq:
                set_val_flag("-tcp-masquerade", tcp_masq)
            else:
                remove_flag("-tcp-masquerade")
        elif tcp_masq and not has_flag("-tcp-masquerade"):
            set_val_flag("-tcp-masquerade", tcp_masq)

if has_fw_flag:
    remove_flag("-firewall")
    if not enable_fw:
        pairs.append(["-firewall=false", None])

if mesh_dir:
    set_val_flag("-mesh", mesh_dir)
    if mesh_out:
        set_val_flag("-out", mesh_out)
    else:
        remove_flag("-out")
else:
    remove_flag("-mesh")
    remove_flag("-out")

if has_control and not has_flag("-control"):
    set_val_flag("-control", f"unix:{control_sock}")

if low_ram and has_conn_window and not has_flag("-conn-window"):
    set_val_flag("-conn-window", "16M")

flat = []
for k, v in pairs:
    flat.append(k)
    if v is not None:
        flat.append(v)

out_file.write_text(" ".join(flat) + "\n", encoding="utf-8")
PY
        IFS= read -r cur_flags < "${flags_out_file}" || true
        rm -f "${flags_out_file}"

        local -a upgrade_args=()
        local tok
        # 关闭通配符展开后按空白切分，并严格校验每一个启动参数 token
        set -f
        read -r -a upgrade_args <<< "${cur_flags}"
        set +f
        for tok in "${upgrade_args[@]}"; do
            validate_exec_token "${tok}" || die "现有配置 TSUBASA_FLAGS 含不安全参数: ${tok}"
        done
        cur_flags="${upgrade_args[*]}"

        local hop_meta="off"
        if [[ "${ENABLE_HOP}" == "1" ]]; then
            hop_meta="${HOP_RANGE}"
        fi

        local final_link_host
        if [[ "${LINK_HOST_EXPLICIT}" == "1" ]]; then
            final_link_host="${LINK_HOST}"
        else
            final_link_host="$(read_env_var YAMABIKO_HOST)"
        fi
        local final_domain="${DOMAIN:-$(read_env_var YAMABIKO_DOMAIN)}"

        python3 - "${ENV_FILE}" "${cur_flags}" "${PORT}" "${TCP_PORT}" "${TUN_ADDR}" "${low_ram_flag}" "${WAN_IF}" "${LOOK}" "${LOOK_SITE}" "${FAKETCP_PORT}" "${final_sni}" "${hop_meta}" "${mid_ram_flag}" "${ENABLE_FIREWALL}" "${MESH_DIR}" "${MESH_OUT}" "${final_cert_sni}" "${final_link_host}" "${final_domain}" <<'PY'
import os, sys, tempfile
from pathlib import Path

p = Path(sys.argv[1])
updates = {
    "TSUBASA_FLAGS": sys.argv[2],
    "YAMABIKO_PORT": sys.argv[3],
    "YAMABIKO_TCP_PORT": sys.argv[4],
    "YAMABIKO_TUN_ADDR": sys.argv[5],
    "YAMABIKO_LOOK": sys.argv[8],
    "YAMABIKO_LOOK_SITE": sys.argv[9],
    "YAMABIKO_FAKETCP_PORT": sys.argv[10],
    "YAMABIKO_SNI": sys.argv[11],
    "YAMABIKO_HOP": sys.argv[12],
    "YAMABIKO_FIREWALL": sys.argv[14],
    "YAMABIKO_MESH_DIR": sys.argv[15],
    "YAMABIKO_OUT": sys.argv[16],
    "YAMABIKO_CERT_SNI": sys.argv[17],
    "YAMABIKO_HOST": sys.argv[18],
    "YAMABIKO_DOMAIN": sys.argv[19],
}
low_ram = sys.argv[6] == "1"
mid_ram = sys.argv[13] == "1"
wan_if = sys.argv[7]
if wan_if:
    updates["YAMABIKO_WAN_IF"] = wan_if
if low_ram:
    updates["GOMEMLIMIT"] = "140MiB"
    updates["GOGC"] = "50"
elif mid_ram:
    updates["GOMEMLIMIT"] = "400MiB"

# On >1200 MiB VPSes, omit legacy 768MiB GOMEMLIMIT cap so upstream heedMemory() auto-sizes to 75% RAM/cgroup.
drop_legacy_gomem = (not low_ram) and (not mid_ram)

lines = p.read_text().splitlines()
seen = set()
out = []
for line in lines:
    key = line.split("=", 1)[0] if "=" in line else ""
    if drop_legacy_gomem and key == "GOMEMLIMIT" and line.strip() == "GOMEMLIMIT=768MiB":
        continue
    if key in updates:
        out.append(f"{key}={updates[key]}")
        seen.add(key)
    else:
        out.append(line)
for k, v in updates.items():
    if k not in seen:
        out.append(f"{k}={v}")

fd, tmp_path = tempfile.mkstemp(prefix=".tun.env.", dir=str(p.parent))
try:
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")
    os.replace(tmp_path, p)
except Exception:
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    raise
PY
        chmod 0600 "${ENV_FILE}"

        # 迁移/重写为无 /bin/sh 词法展开的 hardened 直接 ExecStart 单元文件
        write_tun_service "${upgrade_args[@]}"
        systemctl daemon-reload
    fi

    if [[ "${need_fw}" == "1" ]]; then
        configure_firewall
    elif [[ -n "${WAN_IF}" ]] && command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        ufw route allow in on tsub0 out on "${WAN_IF}" comment "Yamabiko Tsubasa Forward" >/dev/null 2>&1 || true
    fi

    local new_env_sha="" new_unit_sha=""
    new_env_sha="$(sha256sum "${ENV_FILE}" 2>/dev/null | awk '{print $1}' || true)"
    new_unit_sha="$(sha256sum "${TUN_SERVICE}" 2>/dev/null | awk '{print $1}' || true)"

    if [[ -n "${old_num}" ]] && version_ge "${old_num}" "313.05" \
       && [[ -n "${old_env_sha}" && "${old_env_sha}" == "${new_env_sha}" ]] \
       && [[ -n "${old_unit_sha}" && "${old_unit_sha}" == "${new_unit_sha}" ]] \
       && systemctl is-active --quiet tsubasa-tun.service; then
        info "检测到运行中版本 (${old_num}) 已 >= 313.05 且配置与 systemd 单元未变，执行 systemctl reload (0.2s 无损热升级)..."
        systemctl reload tsubasa-tun.service
    else
        systemctl restart tsubasa-tun.service
    fi
    local hop_needs_upgrade="0"
    if [[ "${ENABLE_HOP}" == "1" ]]; then
        if [[ ! -f "${HOP_NFT_FILE}" ]] || ! grep -q 'priority -92' "${HOP_NFT_FILE}" 2>/dev/null; then
            hop_needs_upgrade="1"
        fi
    fi
    if [[ "${PORT_EXPLICIT}" == "1" || "${HOP_EXPLICIT}" == "1" || "${hop_needs_upgrade}" == "1" ]]; then
        configure_porthop_service
    fi
    verify_deployment
    print_share_link
}

do_status() {
    if [[ "${JSON_OUTPUT}" == "1" ]]; then
        local st_ver="uninstalled" st_active st_hop_active st_tun st_udp st_tcp st_look st_look_site st_faketcp st_mesh st_out st_port st_tcp_port st_fw cur_flags ctl_sock users_json="[]" flows_json="[]"
        [[ -x "${BIN_PATH}" ]] && st_ver="$("${BIN_PATH}" -version 2>&1 || echo "unknown")"
        st_active="$(systemctl is-active tsubasa-tun.service 2>/dev/null || echo "inactive")"
        st_hop_active="$(systemctl is-active tsubasa-porthop.service 2>/dev/null || echo "inactive")"
        st_tun="$(ip -4 -o addr show dev tsub0 2>/dev/null | awk '{print $4; exit}' || true)"
        cur_flags="$(read_env_var TSUBASA_FLAGS)"
        ctl_sock="$(extract_control_sock "${cur_flags}")"
        st_udp="$(ss -H -ulnp 2>/dev/null | awk '/tsubasa-tun/ {print $4}' | paste -sd, - || true)"
        st_tcp="$(ss -H -tlnp 2>/dev/null | awk '/tsubasa-tun/ {print $4}' | paste -sd, - || true)"
        st_look="$(read_env_var YAMABIKO_LOOK)"
        st_look_site="$(read_env_var YAMABIKO_LOOK_SITE)"
        st_faketcp="$(read_env_var YAMABIKO_FAKETCP_PORT)"
        st_mesh="$(read_env_var YAMABIKO_MESH_DIR)"
        st_out="$(read_env_var YAMABIKO_OUT)"
        st_port="$(read_env_var YAMABIKO_PORT)"
        st_tcp_port="$(read_env_var YAMABIKO_TCP_PORT)"
        st_fw="$(read_env_var YAMABIKO_FIREWALL)"
        if [[ -S "${ctl_sock}" ]] && command -v curl >/dev/null 2>&1; then
            users_json="$(curl -fsS --max-time 2 --unix-socket "${ctl_sock}" "http://localhost/v1/users" 2>/dev/null || echo "[]")"
            flows_json="$(curl -fsS --max-time 2 --unix-socket "${ctl_sock}" "http://localhost/v1/flows" 2>/dev/null || echo "[]")"
        fi
        python3 - "${st_ver}" "${st_active}" "${st_hop_active}" "${st_tun}" "${st_udp}" "${st_tcp}" "${st_look}" "${st_look_site}" "${st_faketcp}" "${st_mesh}" "${st_out}" "${st_port}" "${st_tcp_port}" "${st_fw}" "${users_json}" "${flows_json}" <<'PY'
import json, sys
def safe_json(s, default):
    try: return json.loads(s)
    except Exception: return default
print(json.dumps({
    "version": sys.argv[1],
    "active": sys.argv[2],
    "porthop_active": sys.argv[3],
    "tun_addr": sys.argv[4],
    "udp_listen": [x for x in sys.argv[5].split(",") if x],
    "tcp_listen": [x for x in sys.argv[6].split(",") if x],
    "look": sys.argv[7] or "auto",
    "look_site": sys.argv[8],
    "faketcp_port": sys.argv[9],
    "mesh_dir": sys.argv[10],
    "mesh_out": sys.argv[11],
    "port": sys.argv[12],
    "tcp_port": sys.argv[13],
    "firewall": sys.argv[14] != "0",
    "users": safe_json(sys.argv[15], []),
    "flows": safe_json(sys.argv[16], []),
}, ensure_ascii=False, indent=2))
PY
        return 0
    fi
    printf "${C_BOLD}=== Yamabiko / Tsubasa 节点状态 ===${C_RESET}\n"
    if [[ -x "${BIN_PATH}" ]]; then
        printf "版本      : %s\n" "$("${BIN_PATH}" -version 2>&1)"
    else
        printf "版本      : 未安装\n"
    fi
    printf "tun 服务  : %s\n" "$(systemctl is-active tsubasa-tun.service 2>/dev/null || true)"
    printf "跳跃服务  : %s\n" "$(systemctl is-active tsubasa-porthop.service 2>/dev/null || echo '未启用')"
    printf "虚拟网卡  : %s\n" "$(ip -4 -o addr show dev tsub0 2>/dev/null | awk '{print $4; exit}' || echo '未启动')"
    local udp_listen tcp_listen ctl_sock cur_flags
    cur_flags="$(read_env_var TSUBASA_FLAGS)"
    ctl_sock="$(extract_control_sock "${cur_flags}")"
    udp_listen="$(ss -H -ulnp 2>/dev/null | awk '/tsubasa-tun/ {print $4}' | paste -sd, - || true)"
    tcp_listen="$(ss -H -tlnp 2>/dev/null | awk '/tsubasa-tun/ {print $4}' | paste -sd, - || true)"
    printf "UDP 监听  : %s\n" "${udp_listen:-无}"
    printf "TCP 监听  : %s\n" "${tcp_listen:-无}"
    local st_look st_look_site st_faketcp st_mesh st_out st_port st_fw
    st_look="$(read_env_var YAMABIKO_LOOK)"
    st_look_site="$(read_env_var YAMABIKO_LOOK_SITE)"
    st_faketcp="$(read_env_var YAMABIKO_FAKETCP_PORT)"
    st_mesh="$(read_env_var YAMABIKO_MESH_DIR)"
    st_out="$(read_env_var YAMABIKO_OUT)"
    st_port="$(read_env_var YAMABIKO_PORT)"
    st_fw="$(read_env_var YAMABIKO_FIREWALL)"
    if [[ -z "${st_port}" ]]; then
        st_port="$(printf '%s' "${cur_flags}" | sed -nE 's/.*-listen[[:space:]]+[^[:space:]]*:([0-9]+).*/\1/p')"
        st_port="${st_port:-15300}"
    fi
    if [[ "${st_look}" == "quic" ]]; then
        printf "拟态模式  : -look quic (%s，Chrome 159 TLS 1.3 TCP 透传)\n" "${st_look_site:-${DEFAULT_LOOK_SITE}}"
    else
        local st_tcp_port
        st_tcp_port="$(read_env_var YAMABIKO_TCP_PORT)"
        st_tcp_port="${st_tcp_port:-${st_port}}"
        printf "拟态模式  : v314.03 全栈自动拟态 (UDP/Fake-TCP + TCP :%s 自动识别 look=quic / look=tls / TCP-TLS / HTTPS 伪装%s)\n" "${st_tcp_port}" "${st_look_site:+, 目标: ${st_look_site}}"
    fi
    if [[ -n "${st_faketcp}" ]]; then
        printf "Fake-TCP  : TCP :%s (内核原生 TCP 监听 + TCP_REPAIR 接管)\n" "${st_faketcp}"
    fi
    if [[ "${st_fw}" == "0" ]] || printf '%s' "${cur_flags}" | grep -qE '(^|[[:space:]])-firewall=false([[:space:]]|$)'; then
        printf "内置防火墙: 已关闭 (-firewall=false)\n"
    else
        local nft_tables=""
        nft_tables="$(nft list tables 2>/dev/null | awk '/tsubasa_/ {print $2 ":" $3}' | paste -sd', ' - || true)"
        printf "内置防火墙: 已开启 (%s)\n" "${nft_tables:-无活跃 tsubasa_* 表}"
    fi
    if [[ -n "${st_mesh}" ]]; then
        printf "Mesh 组网 : %s%s\n" "${st_mesh}" "${st_out:+ (出口 -out=${st_out})}"
    fi
    if [[ -S "${ctl_sock}" ]]; then
        printf "控制接口  : %s (已就绪)\n" "${ctl_sock}"
    else
        printf "控制接口  : 未就绪 (%s)\n" "${ctl_sock}"
    fi
    printf "可用内存  : %s MiB / %s MiB\n" "$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo '?')" "$(get_ram_mb)"

    if [[ -n "${st_mesh}" && -x "${BIN_PATH}" && -f "${st_mesh}/network" ]]; then
        printf "\n${C_BOLD}--- Mesh 网络节点 (tsubasa-tun mesh show) ---${C_RESET}\n"
        "${BIN_PATH}" mesh show "${st_mesh}" 2>/dev/null || printf "  (mesh show 查询失败)\n"
    fi

    if [[ -S "${ctl_sock}" ]] && command -v curl >/dev/null 2>&1; then
        local users_json flows_json
        users_json="$(curl -fsS --max-time 2 --unix-socket "${ctl_sock}" "http://localhost/v1/users" 2>/dev/null || true)"
        flows_json="$(curl -fsS --max-time 2 --unix-socket "${ctl_sock}" "http://localhost/v1/flows" 2>/dev/null || true)"

        printf "\n${C_BOLD}--- 控制面用户统计 (/v1/users) ---${C_RESET}\n"
        if [[ -z "${users_json}" ]]; then
            printf "  (查询失败或控制接口无响应)\n"
        elif command -v python3 >/dev/null 2>&1; then
            python3 - "${users_json}" <<'PY'
import json, sys
def fmt_bytes(n):
    n = float(n or 0)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return f"{int(n)} B" if unit == "B" else f"{n:.2f} {unit}"
        n /= 1024
try:
    users = json.loads(sys.argv[1])
except Exception:
    print(" ", sys.argv[1])
    sys.exit(0)
if not users:
    print("  暂无活跃用户记录")
else:
    for u in users:
        name = u.get("name") or "(shared)"
        print(f"  用户={name}  会话={u.get('sessions', 0)}  活跃流={u.get('flows', 0)}  上行={fmt_bytes(u.get('bytes_from_client'))}  下行={fmt_bytes(u.get('bytes_to_client'))}  自={u.get('since', '-')}")
PY
        else
            printf "  %s\n" "${users_json}"
        fi

        printf "\n${C_BOLD}--- 控制面活跃连接流 (/v1/flows) ---${C_RESET}\n"
        if [[ -z "${flows_json}" ]]; then
            printf "  (查询失败或控制接口无响应)\n"
        elif command -v python3 >/dev/null 2>&1; then
            python3 - "${flows_json}" <<'PY'
import json, sys
def fmt_bytes(n):
    n = float(n or 0)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return f"{int(n)} B" if unit == "B" else f"{n:.2f} {unit}"
        n /= 1024
try:
    flows = json.loads(sys.argv[1])
except Exception:
    print(" ", sys.argv[1])
    sys.exit(0)
if not flows:
    print("  暂无活跃连接流")
else:
    print(f"  当前活跃流总数: {len(flows)}")
    ordered = sorted(flows, key=lambda f: (f.get("bytes_from_client", 0) + f.get("bytes_to_client", 0)), reverse=True)
    for f in ordered[:20]:
        user = f.get("user") or "(shared)"
        print(f"  [{f.get('kind', '?')}] {user} -> {f.get('to', '?')}  上行={fmt_bytes(f.get('bytes_from_client'))}  下行={fmt_bytes(f.get('bytes_to_client'))}")
    if len(flows) > 20:
        print(f"  ... 其余 {len(flows) - 20} 条已省略")
PY
        else
            printf "  %s\n" "${flows_json}"
        fi
    fi

    if nft list table inet tsubasa_hop >/dev/null 2>&1; then
        printf "\n${C_BOLD}--- 端口跳跃计数 (nft inet tsubasa_hop) ---${C_RESET}\n"
        nft list table inet tsubasa_hop
    elif nft list table ip tsubasa_hop >/dev/null 2>&1; then
        printf "\n${C_BOLD}--- 端口跳跃计数 (nft ip tsubasa_hop) ---${C_RESET}\n"
        nft list table ip tsubasa_hop
        if nft list table ip6 tsubasa_hop >/dev/null 2>&1; then
            nft list table ip6 tsubasa_hop
        fi
    fi

    printf "\n${C_BOLD}--- 最近 15 条服务日志 ---${C_RESET}\n"
    journalctl -u tsubasa-tun.service -n 15 --no-pager 2>/dev/null || true
}

do_uninstall() {
    require_root
    info "开始卸载 Yamabiko / Tsubasa 节点..."

    # 在删除配置目录前提取本节点端口、TUN 子网/网卡名、控制面 socket、公网网卡及 swapfile 归属标记
    local cur_flags tun_addr_cfg tun_if_cfg port_cfg ctl_sock wan_if_cfg mesh_dir_cfg created_swapfile="0"
    cur_flags="$(read_env_var TSUBASA_FLAGS)"
    tun_addr_cfg="$(read_env_var YAMABIKO_TUN_ADDR)"
    if [[ -z "${tun_addr_cfg}" && -n "${cur_flags}" ]]; then
        tun_addr_cfg="$(printf '%s' "${cur_flags}" | sed -nE 's/.*-tun-addr[[:space:]]+([^[:space:]]+).*/\1/p')"
    fi
    tun_addr_cfg="${tun_addr_cfg:-${TUN_ADDR}}"
    tun_if_cfg="$(printf '%s' "${cur_flags}" | sed -nE 's/.*-tun[[:space:]]+([^[:space:]]+).*/\1/p')"
    tun_if_cfg="${tun_if_cfg:-tsub0}"
    port_cfg="$(read_env_var YAMABIKO_PORT)"
    if [[ -z "${port_cfg}" && -n "${cur_flags}" ]]; then
        port_cfg="$(printf '%s' "${cur_flags}" | sed -nE 's/.*-listen[[:space:]]+[^[:space:]]*:([0-9]+).*/\1/p')"
    fi
    port_cfg="${port_cfg:-${PORT}}"
    mesh_dir_cfg="$(read_env_var YAMABIKO_MESH_DIR)"
    ctl_sock="$(extract_control_sock "${cur_flags}")"

    wan_if_cfg="$(read_env_var YAMABIKO_WAN_IF)"
    if [[ -z "${wan_if_cfg}" ]]; then
        detect_wan_if 2>/dev/null || true
        wan_if_cfg="${WAN_IF}"
    fi

    if [[ -f "${SWAP_MARKER_FILE}" ]]; then
        created_swapfile="1"
    elif [[ -f "${SWAP_SYSCTL_FILE}" ]] && grep -qxF '/swapfile none swap sw,pri=-2 0 0' /etc/fstab 2>/dev/null; then
        created_swapfile="1"
    fi

    systemctl disable --now tsubasa-porthop.service 2>/dev/null || true
    systemctl disable --now tsubasa-tun.service 2>/dev/null || true

    # 清理低内存节点安装的 zram 服务与脚本
    if systemctl list-unit-files yamabiko-zram.service >/dev/null 2>&1 || [[ -f "${ZRAM_SERVICE}" ]]; then
        systemctl disable --now yamabiko-zram.service 2>/dev/null || true
        swapoff /dev/zram0 2>/dev/null || true
    fi
    rm -f "${HOP_SERVICE}" "${TUN_SERVICE}" "${ZRAM_SERVICE}" "${ZRAM_SCRIPT}" \
          "${SWAP_SYSCTL_FILE}" "${SYSCTL_FILE}" "${CERTBOT_HOOK}" \
          /etc/systemd/system/tsubasa-tun.service.d/mem.conf
    rmdir /etc/systemd/system/tsubasa-tun.service.d 2>/dev/null || true
    systemctl daemon-reload 2>/dev/null || true

    # 仅在确认 /swapfile 由 install-node.sh 创建时卸载并清理 /etc/fstab 记录
    if [[ "${created_swapfile}" == "1" && -f /swapfile ]]; then
        info "清理本脚本创建的 /swapfile..."
        swapoff /swapfile 2>/dev/null || true
        rm -f /swapfile
        if [[ -f /etc/fstab ]]; then
            if ! python3 - <<'PY' 2>/dev/null
from pathlib import Path
p = Path("/etc/fstab")
lines = p.read_text().splitlines(keepends=True)
filtered = [l for l in lines if l.strip() != "/swapfile none swap sw,pri=-2 0 0"]
if len(filtered) != len(lines):
    p.write_text("".join(filtered))
PY
            then
                sed -i '\|^/swapfile none swap sw,pri=-2 0 0$|d' /etc/fstab 2>/dev/null || true
            fi
        fi
    fi

    # 若 UFW 已启用，清理添加的 tsub0 转发规则
    if [[ -n "${wan_if_cfg}" ]] && command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        ufw route delete allow in on tsub0 out on "${wan_if_cfg}" >/dev/null 2>&1 || true
    fi

    nft delete table inet tsubasa_hop 2>/dev/null || true
    nft delete table ip tsubasa_hop 2>/dev/null || true
    nft delete table ip6 tsubasa_hop 2>/dev/null || true
    # 清理 v313.05 -firewall / OpenNAT / ShortWay 残留 nftables 表 (防止 SIGKILL 遗留)
    if [[ -n "${port_cfg}" ]]; then
        nft delete table inet "tsubasa_${port_cfg}" 2>/dev/null || true
    fi
    nft delete table inet "tsubasa_way_${tun_if_cfg}" 2>/dev/null || true
    if [[ "${tun_if_cfg}" != "tsub0" ]]; then
        nft delete table inet tsubasa_way_tsub0 2>/dev/null || true
    fi
    # 严格按本节点 TUN 子网表名清理残留网关 NAT 表与 inet OpenNAT 表，不触碰宿主机其他实例的 tsubasa_gw_* 表
    local gw_fam gw_tbl
    while read -r gw_fam gw_tbl; do
        [[ -n "${gw_fam}" && -n "${gw_tbl}" ]] || continue
        nft delete table "${gw_fam}" "${gw_tbl}" 2>/dev/null || true
        nft delete table inet "${gw_tbl}" 2>/dev/null || true
    done < <(compute_gateway_nft_tables "${tun_addr_cfg}")

    if [[ -S "${ctl_sock}" ]]; then
        rm -f "${ctl_sock}" 2>/dev/null || true
    fi
    rm -rf "${CONF_DIR}" "${DOC_DIR}"
    rm -f "${BIN_PATH}" "${BIN_PATH}.bak" "${SELF_LINK_PATH}" "${SELF_INSTALL_PATH}"
    if [[ -n "${mesh_dir_cfg}" && "${mesh_dir_cfg}" != "${CONF_DIR}" && "${mesh_dir_cfg}" != "${CONF_DIR}/"* && -d "${mesh_dir_cfg}" ]]; then
        warn "已保留外部 Mesh 目录 ${mesh_dir_cfg}（如需彻底清理请手动删除）"
    fi
    ok "卸载完成 (未触碰 nginx / xray / Let's Encrypt 证书 / Go 工具链)"
}

install_self_cli() {
    local src="${BASH_SOURCE[0]:-$0}"
    if [[ -f "${src}" && -r "${src}" ]]; then
        if [[ ! -e "${SELF_INSTALL_PATH}" || ! "${src}" -ef "${SELF_INSTALL_PATH}" ]]; then
            install -d -m 0755 "$(dirname "${SELF_INSTALL_PATH}")" "$(dirname "${SELF_LINK_PATH}")"
            install -m 0755 "${src}" "${SELF_INSTALL_PATH}"
        fi
        ln -sfn "${SELF_INSTALL_PATH}" "${SELF_LINK_PATH}"
    fi
}

do_install() {
    require_root
    require_linux_systemd
    validate_inputs
    detect_wan_if
    check_port_conflicts

    local need_certbot="0"
    if [[ -n "${DOMAIN}" && -z "${CERT_PATH}" ]]; then
        need_certbot="1"
    fi
    install_deps "${need_certbot}"

    build_or_install_binary
    configure_sysctl
    setup_tls_cert
    configure_services
    configure_firewall
    install_self_cli
    verify_deployment
    print_share_link
}

# ---------- 12. 交互式中文管理菜单 ----------
run_interactive_menu() {
    require_root
    require_linux_systemd
    install_self_cli

    local script_exec="${SELF_INSTALL_PATH}"
    [[ -x "${script_exec}" ]] || script_exec="${BASH_SOURCE[0]:-$0}"

    while true; do
        local m_ver="未安装" m_state="未安装" m_port="-" m_ft="关闭" m_look="-" m_site="-" m_mesh="关闭"
        if [[ -x "${BIN_PATH}" ]]; then
            m_ver="$("${BIN_PATH}" -version 2>&1 | awk '{print $2}' || echo "已安装")"
        fi
        if [[ -f "${ENV_FILE}" ]]; then
            m_state="$(systemctl is-active tsubasa-tun.service 2>/dev/null || echo "inactive")"
            m_port="$(read_env_var YAMABIKO_PORT)"
            m_ft="$(read_env_var YAMABIKO_FAKETCP_PORT)"
            m_look="$(read_env_var YAMABIKO_LOOK)"
            m_site="$(read_env_var YAMABIKO_LOOK_SITE)"
            m_mesh="$(read_env_var YAMABIKO_MESH_DIR)"
            m_port="${m_port:-15300}"
            m_ft="${m_ft:-关闭}"
            m_look="${m_look:-auto}"
            m_site="${m_site:-${DEFAULT_LOOK_SITE}}"
            m_mesh="${m_mesh:-关闭}"
        fi

        printf '\n'
        printf "${C_CYAN}======================================================================${C_RESET}\n"
        printf "${C_BOLD}  Yamabiko / Tsubasa 一体化节点管理菜单 (${BUILD_VERSION})${C_RESET}\n"
        printf "${C_CYAN}======================================================================${C_RESET}\n"
        printf "  状态: %-10s | 版本: %-18s | 主端口: %s\n" "${m_state}" "${m_ver}" "${m_port}"
        printf "  Fake-TCP: %-6s | 拟态: %-6s (%s)\n" "${m_ft}" "${m_look}" "${m_site}"
        printf "  Mesh: %s\n" "${m_mesh}"
        printf "${C_CYAN}----------------------------------------------------------------------${C_RESET}\n"
        printf "  ${C_GREEN}1)${C_RESET} 一键全功能部署 / 重装 (UDP+跳跃+TCP/TLS+自动Fake-TCP+防火墙)\n"
        printf "  ${C_GREEN}2)${C_RESET} 开启 / 修改 / 关闭 Fake-TCP (秒级生效，免重编 Go)\n"
        printf "  ${C_GREEN}3)${C_RESET} 切换拟态模式与伪装 SNI (auto / quic / 自定义域名)\n"
        printf "  ${C_GREEN}4)${C_RESET} 修改主端口 / 端口跳跃 / Let's Encrypt 域名证书\n"
        printf "  ${C_GREEN}5)${C_RESET} Mesh 私有组网管理 (初始化 / 加入 / 设置出口 / 关闭)\n"
        printf "  ${C_GREEN}6)${C_RESET} 查看服务状态、在线用户、活跃流与防火墙计数\n"
        printf "  ${C_GREEN}7)${C_RESET} 打印全平台导入链接 (默认 QUIC 通用三栈 / Fake-TCP / 原版 v314.03)\n"
        printf "  ${C_GREEN}8)${C_RESET} 无损升级 / 0.2s 热重载至最新 ${BUILD_VERSION}\n"
        printf "  ${C_RED}9)${C_RESET} 完整卸载节点与清理全部规则\n"
        printf "  0) 退出\n"
        printf "${C_CYAN}======================================================================${C_RESET}\n"
        local choice=""
        read -r -p "请选择 [0-9]: " choice || break

        case "${choice}" in
            1)
                local in_name="" in_sni="" in_ft=""
                read -r -p "节点备注名 (直接回车自动识别地区): " in_name || true
                read -r -p "伪装 SNI 域名 (默认 ${DEFAULT_SNI}): " in_sni || true
                read -r -p "Fake-TCP 端口 (默认 auto 空闲用 443 否则 15301；填 none 关闭): " in_ft || true
                local -a cmd=(bash "${script_exec}" --yes)
                [[ -n "${in_name}" ]] && cmd+=(--name "${in_name}")
                [[ -n "${in_sni}" ]] && cmd+=(--sni "${in_sni}")
                [[ -n "${in_ft}" ]] && cmd+=(--faketcp-port "${in_ft}")
                "${cmd[@]}" || warn "部署未完成，请查看上方报错信息"
                ;;
            2)
                [[ -f "${ENV_FILE}" ]] || { warn "请先执行选项 1 完成安装"; continue; }
                local in_ft=""
                read -r -p "输入 Fake-TCP 端口或范围 (如 443 / 15301 / 15400-15463 / auto，输入 none 关闭): " in_ft || true
                [[ -n "${in_ft}" ]] || continue
                bash "${script_exec}" --apply --faketcp-port "${in_ft}" || warn "修改 Fake-TCP 失败"
                ;;
            3)
                [[ -f "${ENV_FILE}" ]] || { warn "请先执行选项 1 完成安装"; continue; }
                local in_look="" in_sni=""
                read -r -p "拟态模式 [auto / quic] (默认 auto): " in_look || true
                in_look="${in_look:-auto}"
                read -r -p "伪装 SNI 域名 (默认 ${DEFAULT_SNI}): " in_sni || true
                in_sni="${in_sni:-${DEFAULT_SNI}}"
                bash "${script_exec}" --apply --look "${in_look}" --sni "${in_sni}" --look-site "${in_sni}:443" || warn "切换拟态失败"
                ;;
            4)
                [[ -f "${ENV_FILE}" ]] || { warn "请先执行选项 1 完成安装"; continue; }
                local in_port="" in_hop="" in_domain=""
                read -r -p "主监听端口 (留空保持不变): " in_port || true
                read -r -p "UDP 跳跃段 (如 15000-15999，输入 off 关闭，留空不变): " in_hop || true
                read -r -p "Let's Encrypt 证书域名 (留空不变): " in_domain || true
                local -a cmd=(bash "${script_exec}" --apply)
                [[ -n "${in_port}" ]] && cmd+=(--port "${in_port}")
                if [[ "${in_hop}" == "off" || "${in_hop}" == "none" ]]; then
                    cmd+=(--no-hop)
                elif [[ -n "${in_hop}" ]]; then
                    cmd+=(--hop "${in_hop}")
                fi
                [[ -n "${in_domain}" ]] && cmd+=(--domain "${in_domain}")
                "${cmd[@]}" || warn "修改端口/证书失败"
                ;;
            5)
                [[ -f "${ENV_FILE}" ]] || { warn "请先执行选项 1 完成安装"; continue; }
                printf "  a) 初始化新 Mesh 网络 (/etc/tsubasa/mesh)\n"
                printf "  b) 使用口令加入已有 Mesh 网络 (tsubasa-join:...)\n"
                printf "  c) 设置/取消 Mesh 出口 (--out)\n"
                printf "  d) 关闭本机 Mesh\n"
                local mc=""
                read -r -p "选择 [a/b/c/d]: " mc || true
                case "${mc}" in
                    a|A) bash "${script_exec}" --apply --mesh /etc/tsubasa/mesh --mesh-new || warn "初始化 Mesh 失败" ;;
                    b|B)
                        local jline=""
                        read -r -p "粘贴 tsubasa-join:... 或 tsubasa-share:... 口令: " jline || true
                        [[ -n "${jline}" ]] && TSUBASA_MESH_JOIN="${jline}" bash "${script_exec}" --apply --mesh /etc/tsubasa/mesh || warn "加入 Mesh 失败"
                        ;;
                    c|C)
                        local mout=""
                        read -r -p "出口节点名 (NAME 或 BY>NAME，输入 none 恢复直出): " mout || true
                        [[ -n "${mout}" ]] && bash "${script_exec}" --apply --mesh "${m_mesh:-/etc/tsubasa/mesh}" --out "${mout}" || warn "设置出口失败"
                        ;;
                    d|D) bash "${script_exec}" --apply --mesh none || warn "关闭 Mesh 失败" ;;
                esac
                ;;
            6)
                bash "${script_exec}" --status || true
                ;;
            7)
                bash "${script_exec}" --show-link || true
                ;;
            8)
                [[ -f "${ENV_FILE}" ]] || { warn "未检测到已安装节点，请先执行选项 1"; continue; }
                bash "${script_exec}" --upgrade || warn "升级失败，请查看上方日志"
                ;;
            9)
                local confirm=""
                read -r -p "确认完整卸载本节点及清理规则？[y/N]: " confirm || true
                if [[ "${confirm}" == "y" || "${confirm}" == "Y" ]]; then
                    bash "${script_exec}" --uninstall || true
                fi
                ;;
            0|q|Q)
                exit 0
                ;;
            *)
                warn "无效选择: ${choice}"
                ;;
        esac
    done
}

# ---------- 主流程 ----------
main() {
    parse_args "$@"

    case "${ACTION}" in
        menu)
            run_interactive_menu
            exit 0
            ;;
        status)
            do_status
            exit 0
            ;;
        show-link)
            print_share_link
            exit 0
            ;;
        uninstall)
            do_uninstall
            exit 0
            ;;
        upgrade)
            require_root
            require_linux_systemd
            if [[ "${JSON_OUTPUT}" == "1" ]]; then
                exec 3>&1
                exec 1>&2
                JSON_OUT_FD=3
            fi
            install_self_cli
            do_upgrade
            exit 0
            ;;
        install)
            if [[ "${JSON_OUTPUT}" == "1" ]]; then
                exec 3>&1
                exec 1>&2
                JSON_OUT_FD=3
            fi
            do_install
            ;;
    esac
}

main "$@"
