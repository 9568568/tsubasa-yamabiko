# yamabiko TV tv-v6 测评（出口 IP 错 / IPv6 泄漏）

## 实测证据（tv-v5，2026-12-26 电视）
- 节点连上，但出口 IP（经隧道）与直通 IP 完全相同，同为家宽 IPv6（2409 开头）。
- 代理上下行只有 5~6KB/s、累计几百 KB，基本没流量进隧道。

## 定位
- 核心配置 `route.ipv6 = "block"` 本身没错：设计是系统把 IPv6 包送进
  VpnService 适配器、核心拒绝、应用回落 IPv4 经隧道（方案 B）。
  方案 A（IPv6 全进隧道，`route.ipv6 = "tunnel"`）需服务端适配器 IPv6
  网段与 tun-addr 双栈配合，服务端现状未核实，电视看视频优先能播且
  不泄漏，选 B。
- 泄漏点在捕获侧：`Builder` 从未调用 `allowFamily`，且局域网直连开时
  IPv6 路由是补集（排除 fe80::/10、fc00::/7 的 10 条 CIDR）而非 ::/0；
  电视 ROM 上全局 IPv6 未被适配器捕获，直连家宽。
- 出口 IP 检测也有误导：单查先试 IPv4 服务、失败落到双栈服务，泄漏时
  把家宽 IPv6 标成「经隧道」显示。

## tv-v6 改动
1. `allowFamily(AF_INET)` + `allowFamily(AF_INET6)` 显式双栈。
2. IPv6 路由改 `::/0` 全捕获（局域网直连开关只影响 IPv4；代价 ULA
   局域网 IPv6 设备不直连，fe80 链路本地本就不经 VPN）。
3. 出口 IP 双栈分别查（IPv4 只用 IPv4 服务、IPv6 只用 IPv6 服务），
   显示出口 IPv4/IPv6 与直通 IPv4/IPv6；连接中查到 IPv6 出口或
   IPv4 出口与直通相同，界面明确警告泄漏并记诊断日志。
4. 诊断日志记录路由条数与 v6 全捕获状态。
5. versionCode 6，同签名覆盖 tv-v5、配置保留。手机版共享代码同改
   （allowFamily/::/0/双栈检测对手机同样防泄漏），未重编手机版。

## 自测
- IpLeakTest 单测 10 项全过（电视泄漏场景、拦截正常、未连接不误报、
  IPv4 泄漏、族校验）。
- 构建成功；aapt2 核对包名 com.hass.yamabiko.tv、versionCode 6、
  versionName 310.34-android-tv6；签名证书与 tv-v5 一致。

## 待真机验证（未验证不宣称修好）
- 覆盖装后连 v6vps，刷新 IP：出口 IPv4 应为节点出口（非家宽），
  出口 IPv6 应显示「无（已拦截，正常）」，无泄漏警告。
- 播视频代理流量应明显上来，不再只有几 KB/s。
- 若仍泄漏：拍照出口 IP 区 + 诊断日志（有路由记录），下一步查电视
  ROM 的 VPN IPv6 处理 / 是否需关电视 IPv6 或路由器侧拦截。
