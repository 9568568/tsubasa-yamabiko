# 测评 tv-v8（310.34-android-tv8）

## 用户实测问题（tv-v7）
IPv6 节点（v6vps-hk）连上，海外网站打不开。日志：6 条路径全死（rtt 33–43ms、loss 0%）、看门狗探测失败 2/2、自动重连耗时 29.5 秒。

## 定位（实测证据）
- 服务端 v6vps 日志（21:47–21:48）：FEC 修复开销 200%–1200%（`peer asks 9~12`、`egress repairs/gen` 远超源包），即 tv-v4 起的 `fec min=2 + harq` 在低丢包下仍强制大量冗余，UDP 洪泛打满电视/路由器会话，路径约 1 分钟全死、streams 拨号超时。
- 服务端出口本身正常：v6vps 本机 curl google IPv4 302/0.09s、IPv6 200/0.12s，出口为共享 IPv4。不是节点没流量/出口坏。
- 桌面核心本地复现受限：本机无公网 IPv6；18519 的 IPv6 出口经 WARP，UDP 握手到 v6vps 超时，无法在该机复现数据面。DNS/分流嫌疑无证据支持为根因（路径层先死）。

## 改动
1. TV FEC 回到普通 `enabled = true`（与手机版相同自适应冗余），去掉 `min=2/harq`；连接时无条件 strip 旧持久化配置里的 min/harq，覆盖装后不用手动改。
2. TV paths 上限 4→3（下限 2），减少 UDP 会话数。
3. 设置页「日志与诊断」新增「一键诊断」：连接状态、DNS 解析（google/youtube）、海外 TCP 1.1.1.1:80、海外 HTTPS、出口 IPv4/IPv6、最近路径状态，结果落诊断日志。

## 自测
- ConfigFallback 单测 15 项全过（含新增 stripFecRedundancy 4 项）。
- 构建成功，aapt2 核对包名 com.hass.yamabiko.tv、versionCode 8、同签名覆盖 tv-v7、配置保留。
- 手机版共享代码同改（strip 对手机版同样是防御），未重编手机版。

## 待真机验证（未验证不宣称修好）
- APP 内检查更新升 tv-v8（或 U 盘覆盖），断开重连 v6vps，播 10 分钟海外视频看是否还断、诊断日志重连次数。
- 海外仍打不开：跑一键诊断拍照结果（DNS/TCP/HTTPS 哪项失败）。
