# yamabiko TV 版 tv-v4 测评（2026-12-26）

用户要求：电视版继续优化 IPv6，以 IPv6 节点为主（IPv4 节点没流量额度，
不能靠切 IPv4 解决）。

## 实测证据（tv-v3，电视真机）
连 v6vps-hk IPv6 节点 20:36:42 连接成功 mtu=1280，下行 11.5MB 后约
76 秒看门狗探测失败 1/2（pathsDead=false），20:38:24 失败 2/2
pathsDead=true 自动重连。切 IPv4 节点稳定不断。服务端 tsubasa 正常、
负载低；手机同 IPv6 节点正常。嫌疑：电视 WiFi/路由器 IPv6 UDP 路径
不稳（防火墙/NAT 状态超时、UDP 限速丢包、IPv6 地址变化、网卡省电）。
根因无真机进一步日志，未断定。

## 核心可调项核查
配置键（310.34 桌面核心实测校验）：keepalive、paths、tun-mtu、
fec.enabled/min/harq 均被接受（对照组未知键被拒，证明校验真跑）。
hop（端口跳变）语义在现有源码不可见，未盲目启用；重连本身换新源端口。

## tv-v4 改动（TV 专属，手机版参数不变）
1. IPv6 抗丢包参数组合：keepalive 5s→3s（防 UDP 状态超时）；
   paths 上限 2→强制 3~4 路不同源端口冗余；tun-mtu 1280→1180
   （线上包低于 IPv6 最小 MTU，避 PMTU 黑洞/分片）；
   FEC 强制开 + min=2 冗余 + harq 开（节点关 FEC 电视上不生效，
   流量页已标注）。
2. 路径自愈提前：看门狗 TV 探测 20s→10s 一拍、宽限 30s→20s、
   探测超时 6s→5s；1 次探测失败 + 已有路径死亡 + 下行停滞
   （<8KB/拍）即提前重连，不等全死；下行还在走不误杀。
   重连退避 TV 1/2/4/8/15s（原 2/5/10/20/30s）。
3. IPv6 地址变化检测：每拍比对物理网卡全局 IPv6 集合，前缀/临时
   地址轮换或 IPv6 掉线即主动重连并记日志。
4. 诊断日志增强：本地 IPv6 地址、每条路径存活/rtt/loss/sent/recv
   （变化时记）、探测失败带 downDelta 与 deadPaths 计数、重连耗时。

## 自测
- WatchdogLogic 纯逻辑单测 14 项全过（提前自愈/不误杀/空闲不杀/
  IPv6 变化/退避），入仓 android/tests/WatchdogLogicTest.kt。
- 310.34 桌面核心校验 tv-v4 参数组合配置通过（仅因无 TUN 权限停）。
- 构建 BUILD_TV_OK；aapt2 核对包名 com.hass.yamabiko.tv、
  versionCode 4、versionName 310.34-android-tv4。
- 签名证书 SHA-256 与 tv-v3 一致，可覆盖安装、配置保留。
- 注意：覆盖安装后须手动断开重连一次，新参数才生效（旧会话配置
  是连接时生成的）。

## 待真机验证（未验证，不宣称修好）
实测方法：覆盖装 tv-v4 → 断开重连 v6vps IPv6 节点 → 播视频
10 分钟 → 看诊断日志：重连次数、路径状态 loss、是否还有
pathsDead=true。若仍约 1 分钟一断，把日志拍照回来，下一步查
路由器 IPv6 防火墙/UDP 限速与电视网卡省电设置。
